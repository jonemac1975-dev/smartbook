import { auth,rtdb, db } from "../../js/firebase-config.js";
import { onAuthStateChanged} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-auth.js";
import { doc, getDoc, updateDoc, serverTimestamp} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-firestore.js";
import { getVaultKey, recordVaultActivity, onVaultLocked, isVaultUnlocked} from "../../scripts/vault-session.js";
import { uploadMedia, downloadMedia, deleteMedia} from "../../js/media-api.js";
import { ref, onValue, set, get, update, remove} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-database.js";


let healthInitialized = false;
let healthAbortController = null;
// Bản ghi huyết áp đang được chỉnh sửa.
let healthEditingBpId = null;

// Tránh lưu đồng thời nhiều lần.
let healthBpSaving = false;

// Đánh dấu dữ liệu Health đã tải.
let healthPrivateLoaded = false;

// Phiên bản dữ liệu mã hóa Health.
const HEALTH_PRIVATE_RECORD_ID = "health-private-v1";
const HEALTH_PRIVATE_RECORD_TYPE = "health-records";
const HEALTH_PRIVATE_VERSION = 1;

const healthData = {
  bloodPressure: [],
  diseases: [],
  visits: []
};

const healthPreviewUrls = new Set();
// Trạng thái chỉnh sửa hồ sơ bệnh tật và khám chữa bệnh.
const healthEditingMedicalId = {
  disease: null,
  visit: null
};

// Tránh lưu đồng thời nhiều hồ sơ.
const healthMedicalSaving = {
  disease: false,
  visit: false
};

// Ảnh đang có trong form: ảnh cũ hoặc File mới.
const healthPendingImages = {
  disease: [],
  visit: []
};

// Theo dõi URL ảnh đã giải mã để thu hồi khi cần.
const healthSavedImageUrls = {
  disease: new Set(),
  visit: new Set()
};

// Liên kết phần tử xem trước với metadata ảnh hoặc File.
const healthPreviewItemData = new WeakMap();

let healthCurrentPeriod = "week";
let healthCurrentWeekOffset = 0;
let healthCurrentDayOffset = 0;

/* =========================================================
   HEALTH - ĐỌC HỒ SƠ PERSON ĐÃ MÃ HÓA
   Không ghi đè privateData của Person.
   ========================================================= */

const HEALTH_PERSON_RECORD_ID = "person-private-v1";
const HEALTH_PERSON_RECORD_TYPE = "profile-and-documents";
const HEALTH_PERSON_VERSION = 1;

let healthPersonObjectUrls = new Set();
let healthAuthUnsubscribe = null;
let healthVaultUnsubscribe = null;
let healthCurrentUid = null;

// Chuyển Base64 thành Uint8Array.
function healthBase64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

// Dẫn xuất khóa giải mã đúng chuẩn Person.
async function healthDerivePersonKey(masterKey, salt, uid) {
  const info = new TextEncoder().encode(
    `SMARTBOOK|PERSON|1|${uid}|${HEALTH_PERSON_RECORD_ID}|${HEALTH_PERSON_RECORD_TYPE}`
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
    ["decrypt"]
  );
}

// Tạo AAD đúng chuẩn Person.
function healthCreatePersonAAD(uid) {
  return new TextEncoder().encode(JSON.stringify({
    app: "SMARTBOOK",
    page: "person",
    uid,
    recordId: HEALTH_PERSON_RECORD_ID,
    recordType: HEALTH_PERSON_RECORD_TYPE,
    version: HEALTH_PERSON_VERSION
  }));
}

// Giải mã privateData Person.
async function healthDecryptPersonPrivateData(envelope, uid) {
  if (
    !envelope ||
    envelope.encrypted !== true ||
    envelope.version !== HEALTH_PERSON_VERSION ||
    envelope.algorithm !== "AES-256-GCM" ||
    envelope.keyDerivation !== "HKDF-SHA-256" ||
    !envelope.salt ||
    !envelope.iv ||
    !envelope.ciphertext
  ) {
    throw new Error("PERSON_PRIVATE_DATA_INVALID");
  }

  const masterKey = getVaultKey();

  if (!masterKey) {
    throw new Error("VAULT_LOCKED");
  }

  const salt = healthBase64ToBytes(envelope.salt);
  const iv = healthBase64ToBytes(envelope.iv);
  const ciphertext = healthBase64ToBytes(envelope.ciphertext);

  if (salt.length !== 32 || iv.length !== 12) {
    throw new Error("PERSON_ENCRYPTION_PARAMETERS_INVALID");
  }

  const aesKey = await healthDerivePersonKey(
    masterKey,
    salt,
    uid
  );

  let plaintext;

  try {
    plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: healthCreatePersonAAD(uid),
        tagLength: 128
      },
      aesKey,
      ciphertext
    );
  } catch {
    throw new Error("PERSON_DECRYPT_FAILED");
  }

  if (!getVaultKey()) {
    throw new Error("VAULT_LOCKED");
  }

  recordVaultActivity();

  return JSON.parse(
    new TextDecoder().decode(plaintext)
  );
}

// =====================================================
// TIỆN ÍCH
// =====================================================

function healthEscape(value = "") {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

function healthToday() {
  const date = new Date();
  const offset = date.getTimezoneOffset() * 60000;
  return new Date(date.getTime() - offset).toISOString().slice(0, 10);
}

function healthCurrentTime() {
  const now = new Date();
  const hours = String(now.getHours()).padStart(2, "0");
  const minutes = String(now.getMinutes()).padStart(2, "0");

  return `${hours}:${minutes}`;
}

function healthFormatDate(value) {
  if (!value) return "";
  const [year, month, day] = value.split("-");
  return `${day}/${month}/${year}`;
}

// Thu hồi toàn bộ URL ảnh đã giải mã.
function healthRevokePersonObjectUrls() {
  healthPersonObjectUrls.forEach(url => {
    URL.revokeObjectURL(url);
  });

  healthPersonObjectUrls.clear();
}

// Hiển thị thông tin mặc định khi chưa có dữ liệu.
function healthResetPersonProfile() {
  healthRevokePersonObjectUrls();

  const avatar = document.getElementById("health-avatar");
  const fullname = document.getElementById("health-fullname");
  const gender = document.getElementById("health-gender");
  const bloodGroup = document.getElementById("health-blood-group");
  const cccd = document.getElementById("health-cccd");

  if (avatar) {
  avatar.innerHTML = "<span>👤</span>";
  }

  if (fullname) fullname.textContent = "Chưa cập nhật";
  if (gender) gender.textContent = "Chưa cập nhật";
  if (bloodGroup) bloodGroup.textContent = "Chưa cập nhật";
  if (cccd) cccd.textContent = "Chưa cập nhật";
}

// Đọc và giải mã hồ sơ Person từ Firestore.
async function healthLoadPersonProfile(uid) {
  healthResetPersonProfile();

  if (!uid || !getVaultKey()) return;

  const userRef = doc(db, "users", uid);
  const userSnap = await getDoc(userRef);

  if (!userSnap.exists()) return;

  const userData = userSnap.data();

  if (!userData.privateData) return;

  const privateData = await healthDecryptPersonPrivateData(
    userData.privateData,
    uid
  );

  // Kiểm tra tài khoản và Vault sau khi giải mã.
  if (
    healthCurrentUid !== uid ||
    !getVaultKey()
  ) {
    return;
  }

  const profile = privateData?.profile || {};

  const fullname = document.getElementById("health-fullname");
  const gender = document.getElementById("health-gender");
  const bloodGroup = document.getElementById("health-blood-group");
  const cccd = document.getElementById("health-cccd");

  if (fullname) {
    fullname.textContent = profile.name || "Chưa cập nhật";
  }

  if (gender) {
    gender.textContent = profile.gender || "Chưa cập nhật";
  }

  if (bloodGroup) {
    bloodGroup.textContent = profile.bloodGroup || "Chưa cập nhật";
  }

  if (cccd) {
    cccd.textContent = profile.vnid || "Chưa cập nhật";
  }

    // Tải và giải mã avatar từ metadata Person.
  const avatarElement = document.getElementById("health-avatar");
  const avatar = profile.avatar;

  if (avatarElement && avatar && getVaultKey()) {
    try {
      if (!avatar.secureUrl && !avatar.url) {
        throw new Error("AVATAR_URL_MISSING");
      }

      if (
        avatar.encrypted === true &&
        (
          !avatar.encryption ||
          !avatar.category ||
          !avatar.page
        )
      ) {
        throw new Error("AVATAR_ENCRYPTION_METADATA_MISSING");
      }

      const blob = await downloadMedia(avatar);

      if (
        healthCurrentUid !== uid ||
        !getVaultKey()
      ) {
        return;
      }

      healthRevokePersonObjectUrls();

      const objectUrl = URL.createObjectURL(blob);
      healthPersonObjectUrls.add(objectUrl);

avatarElement.onerror = () => {
  console.error("[HEALTH] Avatar render error:", avatarElement.src);
};

const avatarImage = document.createElement("img");

avatarImage.src = objectUrl;
avatarImage.alt = "Ảnh đại diện";
avatarImage.style.width = "100%";
avatarImage.style.height = "100%";
avatarImage.style.objectFit = "cover";
avatarImage.style.borderRadius = "inherit";
avatarImage.style.display = "block";

avatarElement.innerHTML = "";
avatarElement.appendChild(avatarImage);

    } catch (error) {
      console.error("[HEALTH] Avatar loading failed:", error);
    }
  }
}

// Chuyển Uint8Array thành Base64.
function healthToBase64(bytes) {
  let binary = "";
  bytes.forEach(byte => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary);
}

// Chuyển Base64 thành Uint8Array.
function healthFromBase64(value) {
  return Uint8Array.from(atob(value), char => char.charCodeAt(0));
}

// Dẫn xuất khóa AES riêng cho dữ liệu Health từ Vault.
async function healthDeriveEncryptionKey(uid, salt) {
  const masterKey = await getVaultKey();

  if (!masterKey) {
    throw new Error("Vault chưa được mở khóa.");
  }

  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: new TextEncoder().encode(
        `SMARTBOOK|HEALTH|1|${uid}|${HEALTH_PRIVATE_RECORD_ID}|${HEALTH_PRIVATE_RECORD_TYPE}`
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

// Mã hóa toàn bộ dữ liệu sức khỏe.
async function healthEncryptPrivateData(uid, data) {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const key = await healthDeriveEncryptionKey(uid, salt);

  const aad = new TextEncoder().encode(JSON.stringify({
    app: "SMARTBOOK",
    page: "health",
    uid,
    recordId: HEALTH_PRIVATE_RECORD_ID,
    recordType: HEALTH_PRIVATE_RECORD_TYPE,
    version: HEALTH_PRIVATE_VERSION
  }));

  const plaintext = new TextEncoder().encode(JSON.stringify(data));

  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
      tagLength: 128
    },
    key,
    plaintext
  );

  return {
    encrypted: true,
    version: HEALTH_PRIVATE_VERSION,
    algorithm: "AES-256-GCM",
    keyDerivation: "HKDF-SHA-256",
    salt: healthToBase64(salt),
    iv: healthToBase64(iv),
    ciphertext: healthToBase64(new Uint8Array(ciphertext))
  };
}

// Giải mã dữ liệu sức khỏe.
async function healthDecryptPrivateData(uid, envelope) {
  if (!envelope?.encrypted || envelope.version !== HEALTH_PRIVATE_VERSION) {
    throw new Error("Dữ liệu Health không đúng định dạng mã hóa.");
  }

  const salt = healthFromBase64(envelope.salt);
  const iv = healthFromBase64(envelope.iv);
  const ciphertext = healthFromBase64(envelope.ciphertext);

  const key = await healthDeriveEncryptionKey(uid, salt);

  const aad = new TextEncoder().encode(JSON.stringify({
    app: "SMARTBOOK",
    page: "health",
    uid,
    recordId: HEALTH_PRIVATE_RECORD_ID,
    recordType: HEALTH_PRIVATE_RECORD_TYPE,
    version: HEALTH_PRIVATE_VERSION
  }));

  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
      tagLength: 128
    },
    key,
    ciphertext
  );

  return JSON.parse(new TextDecoder().decode(plaintext));
}

// Tạo bản dữ liệu sạch để lưu, không lưu dữ liệu giao diện.
function healthGetPrivatePayload() {
  return {
    bloodPressure: healthData.bloodPressure,
    diseases: healthData.diseases,
    visits: healthData.visits
  };
}

// Tải và giải mã dữ liệu sức khỏe.
async function healthLoadPrivateData(uid) {
  if (!uid || !isVaultUnlocked()) return;

  const snapshot = await getDoc(doc(db, "users", uid));

  if (healthCurrentUid !== uid || !isVaultUnlocked()) return;

  const envelope = snapshot.exists()
    ? snapshot.data().healthPrivateData
    : null;

  if (!envelope) {
    healthData.bloodPressure = [];
    healthData.diseases = [];
    healthData.visits = [];
  } else {
    const data = await healthDecryptPrivateData(uid, envelope);
    if (healthCurrentUid !== uid || !isVaultUnlocked()) return;

    healthData.bloodPressure = Array.isArray(data.bloodPressure)
      ? data.bloodPressure : [];

    healthData.diseases = Array.isArray(data.diseases)
      ? data.diseases : [];

    healthData.visits = Array.isArray(data.visits)
      ? data.visits : [];
  }

  healthPrivateLoaded = true;
  healthRenderBloodPressure();
  healthRenderMedicalList("disease");
  healthRenderMedicalList("visit");
}

// Mã hóa và ghi dữ liệu vào Firestore.
async function healthSavePrivateData() {
  const uid = healthCurrentUid;

  if (!uid || !isVaultUnlocked()) {
    throw new Error("Bạn cần đăng nhập và mở khóa Vault.");
  }

  const envelope = await healthEncryptPrivateData(
    uid,
    healthGetPrivatePayload()
  );

  if (healthCurrentUid !== uid || !isVaultUnlocked()) {
    throw new Error("Phiên Vault đã thay đổi. Không thể lưu dữ liệu.");
  }

  await updateDoc(doc(db, "users", uid), {
  healthPrivateData: envelope,
  healthPrivateUpdatedAt: serverTimestamp()
});

  recordVaultActivity();
}

// =====================================================
// QUẢN LÝ FORM
// =====================================================

function healthOpenForm(type) {
  const form = document.getElementById(`health-${type}-form`);
  if (!form) return;

  // Đóng form khác nếu đang mở.
  document.querySelectorAll(".health-inline-form").forEach(item => {
    if (item !== form) {
      item.hidden = true;
    }
  });

  form.hidden = false;

  const dateInput = form.querySelector('input[type="date"]');
  if (dateInput && !dateInput.value) {
    dateInput.value = healthToday();
  }

const timeInput = form.querySelector('input[type="time"]');
if (
  timeInput &&
  !timeInput.value &&
  !healthEditingBpId
) {
  timeInput.value = healthCurrentTime();
}

  // Đưa form vào vùng nhìn thấy.
  requestAnimationFrame(() => {
    form.scrollIntoView({
      behavior: "smooth",
      block: "nearest"
    });

    const firstInput = form.querySelector(
      'input:not([type="file"]), textarea'
    );

    firstInput?.focus({ preventScroll: true });
  });
}

function healthCloseForm(type, reset = true) {
  const form = document.getElementById(`health-${type}-form`);
  if (!form) return;

if (type === "bp" && reset) {
  healthEditingBpId = null;
}

  if (reset) {
    const previewId = type === "disease"
      ? "health-disease-preview"
      : type === "visit"
        ? "health-visit-preview"
        : null;

    healthResetForm(form.id, previewId);
  }

  form.hidden = true;
}

function healthCloseAllForms() {
  ["bp", "disease", "visit"].forEach(type => {
    healthCloseForm(type, false);
  });
}

// =====================================================
// HIỂN THỊ HUYẾT ÁP
// =====================================================

function healthRenderBloodPressure() {
  const list = document.getElementById("health-bp-list");
  const count = document.getElementById("health-bp-count");

  if (!list || !count) return;

  const records = [...healthData.bloodPressure]
  .sort((a, b) => {
    const dateCompare = b.date.localeCompare(a.date);

    if (dateCompare !== 0) return dateCompare;

    return String(b.time || "").localeCompare(
      String(a.time || "")
    );
  });

  count.textContent = `${records.length} lần đo`;

  if (!records.length) {
    list.innerHTML = '<div class="health-empty-list">Chưa có lần đo nào.</div>';
    healthRenderChart();
    return;
  }

  list.innerHTML = records.map(record => `
    <div class="health-record-row" data-bp-id="${healthEscape(record.id)}">
      <div class="health-record-date">
        <strong>
  ${healthFormatDate(record.date)}
  <small>${record.time || "Chưa rõ giờ"}</small>
</strong>
      </div>

      <div class="health-bp-values">
        <span><b>${record.systolic}</b> Tâm thu</span>
        <span><b>${record.diastolic}</b> Tâm trương</span>
        <span><b>${record.pulse}</b> Nhịp tim</span>

        ${record.glucose != null ? `
          <span>
            <b>${record.glucose}</b> Đường huyết
            <small>mmol/L</small>
          </span>
        ` : ""}
      </div>

      <div class="health-record-actions">
        <button type="button"
          data-bp-edit="${healthEscape(record.id)}">
          Sửa
        </button>

        <button type="button"
          data-bp-delete="${healthEscape(record.id)}">
          Xóa
        </button>
      </div>
    </div>
  `).join("");

  healthRenderChart();
}

// =====================================================
// BIỂU ĐỒ HUYẾT ÁP
// =====================================================

function healthRenderChart() {
  const chart = document.getElementById("health-bp-chart");
  if (!chart) return;

  const pad2 = value => String(value).padStart(2, "0");

  const toISODate = date =>
    `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`;

  const fromISODate = value => {
    const [year, month, day] = String(value || "").split("-").map(Number);
    return new Date(year, month - 1, day);
  };

  const today = new Date();
  today.setHours(0, 0, 0, 0);

  if (healthCurrentPeriod !== "day" && healthCurrentPeriod !== "week") {
    healthCurrentPeriod = "week";
  }

  const currentMonday = new Date(today);
  currentMonday.setDate(
    today.getDate() - ((today.getDay() + 6) % 7)
  );

  let rangeStart;
  let rangeEnd;
  let rangeRecords;
  let periodLabel;
  let axisTicks;

  // ==========================================
  // CHẾ ĐỘ XEM THEO NGÀY
  // ==========================================

  if (healthCurrentPeriod === "day") {
    rangeStart = new Date(today);
    rangeStart.setDate(today.getDate() + healthCurrentDayOffset);

    rangeEnd = new Date(rangeStart);

    rangeRecords = healthData.bloodPressure.filter(
      item => item.date === toISODate(rangeStart)
    );

    periodLabel = healthFormatDate(toISODate(rangeStart));

    axisTicks = [0, 6, 12, 18, 24].map(hour => ({
      position: hour / 24,
      label: `${pad2(hour)}:00`
    }));

  } else {

    // ==========================================
    // CHẾ ĐỘ XEM THEO TUẦN
    // ==========================================

    rangeStart = new Date(currentMonday);

    rangeStart.setDate(
      currentMonday.getDate() + healthCurrentWeekOffset * 7
    );

    rangeEnd = new Date(rangeStart);
    rangeEnd.setDate(rangeStart.getDate() + 6);

    const startISO = toISODate(rangeStart);
    const endISO = toISODate(rangeEnd);

    rangeRecords = healthData.bloodPressure.filter(
      item => item.date >= startISO && item.date <= endISO
    );

    periodLabel =
      `${healthFormatDate(startISO)} – ${healthFormatDate(endISO)}`;

    axisTicks = Array.from({ length: 7 }, (_, index) => {
      const date = new Date(rangeStart);
      date.setDate(rangeStart.getDate() + index);

      return {
        position: (index + 0.5) / 7,
        label: `${pad2(date.getDate())}/${pad2(date.getMonth() + 1)}`
      };
    });
  }

  // Sắp xếp toàn bộ lần đo theo ngày và giờ.
  rangeRecords.sort((a, b) => {
    const dateCompare = String(a.date || "")
      .localeCompare(String(b.date || ""));

    if (dateCompare !== 0) return dateCompare;

    return String(a.time || "").localeCompare(String(b.time || ""));
  });

  // ==========================================
  // KÍCH THƯỚC BIỂU ĐỒ
  // ==========================================

  const width = 760;
  const height = 310;

  const left = 52;
  const right = 52;
  const top = 26;
  const bottom = 54;

  const plotWidth = width - left - right;
  const plotHeight = height - top - bottom;

  // ==========================================
  // TÍNH THANG ĐO
  // ==========================================

  const bpValues = rangeRecords.flatMap(record => [
    Number(record.systolic),
    Number(record.diastolic),
    Number(record.pulse)
  ]).filter(value => Number.isFinite(value) && value > 0);

  const maxValue = Math.max(
    200,
    Math.ceil(Math.max(0, ...bpValues) / 50) * 50
  );

  const glucoseValues = rangeRecords
    .map(record => Number(record.glucose))
    .filter(value => Number.isFinite(value) && value > 0);

  const maxGlucose = Math.max(
    20,
    Math.ceil(Math.max(0, ...glucoseValues) / 5) * 5
  );

  const yBP = value =>
    top + plotHeight - (value / maxValue) * plotHeight;

  const yGlucose = value =>
    top + plotHeight - (value / maxGlucose) * plotHeight;

  // ==========================================
  // TÍNH VỊ TRÍ TỪNG LẦN ĐO
  // ==========================================

  const collisionGroups = new Map();

  rangeRecords.forEach(record => {
    const key = `${record.date}|${record.time || "__unknown_time__"}`;

    if (!collisionGroups.has(key)) {
      collisionGroups.set(key, []);
    }

    collisionGroups.get(key).push(record);
  });

  const recordPositions = new Map();

  rangeRecords.forEach(record => {
    const date = fromISODate(record.date);

    const groupKey =
      `${record.date}|${record.time || "__unknown_time__"}`;

    const group = collisionGroups.get(groupKey) || [record];
    const indexInGroup = group.indexOf(record);

    // Tách nhẹ các điểm trùng giờ để không che khuất nhau.
    const collisionOffset =
      (indexInGroup - (group.length - 1) / 2) *
      (healthCurrentPeriod === "day" ? 0.012 : 0.025);

    // Nếu chưa có giờ, đặt ở giữa vùng ngày.
    let fractionOfDay = 0.5;

    if (/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(String(record.time || ""))) {
      const [hours, minutes] = record.time.split(":").map(Number);

      fractionOfDay = (hours * 60 + minutes) / 1440;
    }

    let position;

    if (healthCurrentPeriod === "day") {
      position = fractionOfDay + collisionOffset;

    } else {
      const dayIndex = Math.round(
        (date - rangeStart) / 86400000
      );

      position = (
        dayIndex + fractionOfDay + collisionOffset
      ) / 7;
    }

    position = Math.max(0.005, Math.min(0.995, position));

    recordPositions.set(
      record,
      left + position * plotWidth
    );
  });

  // ==========================================
  // CÁC ĐƯỜNG CHỈ SỐ
  // ==========================================

  const series = [
    {
      key: "systolic",
      label: "Tâm thu",
      color: "#ef4444",
      unit: "mmHg",
      axis: "bp"
    },
    {
      key: "diastolic",
      label: "Tâm trương",
      color: "#3b82f6",
      unit: "mmHg",
      axis: "bp"
    },
    {
      key: "pulse",
      label: "Nhịp tim",
      color: "#16a34a",
      unit: "lần/phút",
      axis: "bp"
    },
    {
      key: "glucose",
      label: "Đường huyết",
      color: "#f59e0b",
      unit: "mmol/L",
      axis: "glucose"
    }
  ];

  // Vẽ tất cả điểm dữ liệu, không chọn riêng bản ghi mới nhất/ngày.
  const drawSeries = item => {
    const points = rangeRecords.map(record => {
      const value = Number(record[item.key]);

      if (!Number.isFinite(value) || value <= 0) {
        return null;
      }

      return {
        x: recordPositions.get(record),
        y: item.axis === "glucose"
          ? yGlucose(value)
          : yBP(value),
        value,
        record
      };
    }).filter(Boolean);

    const line = points.length > 1
      ? `<polyline
          points="${points.map(point =>
            `${point.x},${point.y}`
          ).join(" ")}"
          fill="none"
          stroke="${item.color}"
          stroke-width="2.5"
          stroke-linecap="round"
          stroke-linejoin="round"
          opacity="0.85"
        />`
      : "";

    const circles = points.map(point => {
      const timeLabel = point.record.time || "Chưa rõ giờ";
      const dateLabel = healthFormatDate(point.record.date || "");

      return `
        <circle
          cx="${point.x}"
          cy="${point.y}"
          r="5"
          fill="${item.color}"
          stroke="#ffffff"
          stroke-width="1.8"
        >
          <title>
            ${dateLabel} ${timeLabel}
            · ${item.label}: ${point.value} ${item.unit}
          </title>
        </circle>
      `;
    }).join("");

    return line + circles;
  };

  // ==========================================
  // CẬP NHẬT CHẾ ĐỘ HIỂN THỊ
  // ==========================================

  const isCurrentPeriod = healthCurrentPeriod === "day"
    ? healthCurrentDayOffset === 0
    : healthCurrentWeekOffset === 0;

  const modeLabel = healthCurrentPeriod === "day"
    ? "Theo dõi theo ngày"
    : "Theo dõi theo tuần";

  const modeLabelElement = document.getElementById(
    "health-chart-mode-label"
  );

  if (modeLabelElement) {
    modeLabelElement.textContent = modeLabel;
  }

  // ==========================================
  // RENDER HTML + SVG
  // ==========================================

  chart.innerHTML = `
    <div class="health-period-tabs" role="group"
      aria-label="Chế độ biểu đồ">

      <button type="button"
        data-health-period="day"
        class="${healthCurrentPeriod === "day" ? "active" : ""}"
        aria-pressed="${healthCurrentPeriod === "day"}">
        Theo ngày
      </button>

      <button type="button"
        data-health-period="week"
        class="${healthCurrentPeriod === "week" ? "active" : ""}"
        aria-pressed="${healthCurrentPeriod === "week"}">
        Theo tuần
      </button>
    </div>

    <div class="health-week-navigation">

      <button type="button"
        class="health-week-btn"
        id="health-chart-prev"
        aria-label="${healthCurrentPeriod === "day" ? "Ngày trước" : "Tuần trước"}">
        ‹
      </button>

      <strong>${periodLabel}</strong>

      <button type="button"
        class="health-week-btn"
        id="health-chart-next"
        aria-label="${healthCurrentPeriod === "day" ? "Ngày sau" : "Tuần sau"}"
        ${isCurrentPeriod ? "disabled" : ""}>
        ›
      </button>
    </div>

    <div class="health-line-legend">
      ${series.map(item => `
        <span>
          <i style="background:${item.color}"></i>
          ${item.label}
        </span>
      `).join("")}
    </div>

    <div class="health-line-chart-wrap">
      <svg
        class="health-line-chart"
        viewBox="0 0 ${width} ${height}"
        role="img"
        aria-label="Biểu đồ ${healthCurrentPeriod === "day" ? "theo ngày" : "theo tuần"}, thể hiện tất cả lần đo">

        ${Array.from({ length: 5 }, (_, index) => {
          const bpValue = (maxValue / 4) * index;
          const glucoseValue = (maxGlucose / 4) * index;
          const yy = yBP(bpValue);

          return `
            <line
              x1="${left}"
              y1="${yy}"
              x2="${width - right}"
              y2="${yy}"
              stroke="#e5e7eb"
              stroke-width="1"
            />

            <text
              x="${left - 9}"
              y="${yy + 4}"
              text-anchor="end"
              fill="#64748b"
              font-size="11">
              ${Math.round(bpValue)}
            </text>

            <text
              x="${width - right + 9}"
              y="${yy + 4}"
              text-anchor="start"
              fill="#d97706"
              font-size="11">
              ${Number(glucoseValue.toFixed(1))}
            </text>
          `;
        }).join("")}

        ${axisTicks.map(tick => {
          const xx = left + tick.position * plotWidth;

          return `
            <line
              x1="${xx}"
              y1="${top}"
              x2="${xx}"
              y2="${top + plotHeight}"
              stroke="#e5e7eb"
              stroke-width="1"
              stroke-dasharray="3 4"
            />

            <text
              x="${xx}"
              y="${height - 17}"
              text-anchor="middle"
              fill="#64748b"
              font-size="11">
              ${tick.label}
            </text>
          `;
        }).join("")}

        ${series.map(drawSeries).join("")}
      </svg>
    </div>

    <div class="health-chart-axis-note">
      <span>Trục trái: mmHg / lần/phút</span>
      <span>Trục phải: mmol/L</span>
    </div>

    <p class="health-chart-empty-note">
      ${rangeRecords.length
        ? `${rangeRecords.length} lần đo trong ${healthCurrentPeriod === "day" ? "ngày" : "tuần"}. Di chuột hoặc chạm vào điểm để xem chi tiết.`
        : `Chưa có dữ liệu đo trong ${healthCurrentPeriod === "day" ? "ngày" : "tuần"} này.`}
    </p>

    ${rangeRecords.some(record => !record.time)
      ? `<p class="health-chart-empty-note">
          Một số bản ghi chưa có giờ đo; các điểm này được đặt trong vùng ngày tương ứng và không suy đoán giờ.
        </p>`
      : ""}
  `;

  // ==========================================
  // SỰ KIỆN CHUYỂN NGÀY / TUẦN
  // ==========================================

  chart.querySelectorAll("[data-health-period]").forEach(button => {
    button.addEventListener("click", () => {
      const nextPeriod = button.dataset.healthPeriod;

      if (nextPeriod !== "day" && nextPeriod !== "week") return;

      healthCurrentPeriod = nextPeriod;
      healthRenderChart();
    });
  });

  chart.querySelector("#health-chart-prev")
    ?.addEventListener("click", () => {
      if (healthCurrentPeriod === "day") {
        healthCurrentDayOffset--;
      } else {
        healthCurrentWeekOffset--;
      }

      healthRenderChart();
    });

  chart.querySelector("#health-chart-next")
    ?.addEventListener("click", () => {
      if (
        healthCurrentPeriod === "day" &&
        healthCurrentDayOffset < 0
      ) {
        healthCurrentDayOffset++;

      } else if (
        healthCurrentPeriod === "week" &&
        healthCurrentWeekOffset < 0
      ) {
        healthCurrentWeekOffset++;
      }

      healthRenderChart();
    });
}

// =====================================================
// HIỂN THỊ LỊCH SỬ BỆNH TẬT / KHÁM CHỮA BỆNH
// =====================================================

// ============================================================
// HEALTH - QUẢN LÝ ẢNH HỒ SƠ BỆNH VÀ KHÁM CHỮA BỆNH
// ============================================================

// Trả về cấu hình các phần tử tương ứng với từng loại hồ sơ.
function healthMedicalConfig(type) {
  const isDisease = type === "disease";

  return {
    type,
    formId: isDisease ? "health-disease-form" : "health-visit-form",
    previewId: isDisease ? "health-disease-preview" : "health-visit-preview",
    inputId: isDisease ? "health-disease-images" : "health-visit-images",
    dateId: isDisease ? "health-disease-date" : "health-visit-date",
    nameId: isDisease ? "health-disease-name" : "health-visit-name",
    notesId: isDisease ? "health-disease-notes" : "health-visit-notes",
    records: isDisease ? healthData.diseases : healthData.visits
  };
}

// Thu hồi URL Blob của các ảnh xem trước trong form.
function healthClearMedicalImages(type) {
  const config = healthMedicalConfig(type);

  healthPendingImages[type].forEach(item => {
    if (item.url) {
      URL.revokeObjectURL(item.url);
      healthPreviewUrls.delete(item.url);
    }
  });

  healthPendingImages[type] = [];

  const preview = document.getElementById(config.previewId);
  const input = document.getElementById(config.inputId);

  if (preview) preview.innerHTML = "";
  if (input) input.value = "";
}

// Thêm một ảnh vào khu vực xem trước.
// kind = "existing": ảnh đã lưu; kind = "new": File mới.
function healthAddMedicalPreview(type, item) {
  const config = healthMedicalConfig(type);
  const preview = document.getElementById(config.previewId);

  if (!preview || !item.url) return;

  const element = document.createElement("div");
  element.className = "health-preview-item";

  const img = document.createElement("img");
  img.src = item.url;
  img.alt = "Ảnh hồ sơ";

  const removeButton = document.createElement("button");
  removeButton.type = "button";
  removeButton.className = "health-preview-remove";
  removeButton.setAttribute("aria-label", "Xóa ảnh");
  removeButton.textContent = "×";

  element.append(img, removeButton);

  // Lưu dữ liệu ảnh bên ngoài DOM để không phải đưa metadata vào HTML.
  healthPreviewItemData.set(element, item);

  removeButton.addEventListener("click", () => {
    healthPendingImages[type] =
      healthPendingImages[type].filter(value => value !== item);

    if (item.url) {
      URL.revokeObjectURL(item.url);
      healthPreviewUrls.delete(item.url);
    }

    element.remove();
  });

  preview.appendChild(element);
}

// Tải ảnh đã mã hóa từ Cloudinary và giải mã để hiển thị.
async function healthLoadMedicalImage(media, img, type) {
  if (!media || !img || !isVaultUnlocked()) return;

  const uid = healthCurrentUid;

  try {
    const blob = await downloadMedia(media);

    // Không hiển thị ảnh nếu người dùng đã đổi tài khoản hoặc khóa Vault.
    if (
      !blob ||
      healthCurrentUid !== uid ||
      !isVaultUnlocked() ||
      !img.isConnected
    ) {
      return;
    }

    const url = URL.createObjectURL(blob);

    healthSavedImageUrls[type].add(url);
    img.src = url;
  } catch (error) {
    console.error("Không thể tải ảnh hồ sơ Health:", error);
    img.alt = "Không thể tải ảnh";
    img.classList.add("health-image-error");
  }
}

// Hiển thị danh sách bệnh tật hoặc lịch sử khám chữa bệnh.

async function healthRenderMedicalList(type) {
  const config = healthMedicalConfig(type);
  const list = document.getElementById(
    type === "disease" ? "health-disease-list" : "health-visit-list"
  );

  if (!list) return;

  if (!config.records.length) {
    list.innerHTML = `
      <div class="health-empty-list">
        ${type === "disease"
          ? "Chưa có thông tin bệnh tật."
          : "Chưa có lịch sử khám chữa bệnh."}
      </div>
    `;
    return;
  }

  // Thu hồi các URL ảnh đã giải mã ở lần hiển thị trước.
  healthSavedImageUrls[type].forEach(url => URL.revokeObjectURL(url));
  healthSavedImageUrls[type].clear();

  const records = config.records
    .slice()
    .sort((a, b) => (b.date || "").localeCompare(a.date || ""));

  list.innerHTML = records.map(record => {
    const images = Array.isArray(record.images) ? record.images : [];

    return `
      <div class="health-medical-record-wrap"
           data-medical-record="${healthEscape(record.id)}">

        <details class="health-medical-record">
          <summary>
            <span class="health-medical-record-title">
              <strong>${healthEscape(record.name || "")}</strong>
              <small>${healthFormatDate(record.date || "")}</small>
            </span>
            <span class="health-record-expand">⌄</span>
          </summary>

          <div class="health-medical-record-content">
            ${record.notes
              ? `<p>${healthEscape(record.notes).replace(/\n/g, "<br>")}</p>`
              : '<p class="health-muted-text">Không có ghi chú.</p>'}

            ${images.length ? `
              <div class="health-saved-images">
                ${images.map((image, index) => `
                  <img
                    data-medical-image="${index}"
                    alt="Hình ảnh hồ sơ"
                    loading="lazy"
                  >
                `).join("")}
              </div>
            ` : ""}

            <!-- Nút thao tác chỉ xuất hiện khi mở hồ sơ -->
            <div class="health-record-actions">
              <button
                type="button"
                data-medical-edit="${healthEscape(record.id)}">
                Sửa
              </button>
              <button
                type="button"
                data-medical-delete="${healthEscape(record.id)}">
                Xóa
              </button>
            </div>
          </div>
        </details>
      </div>
    `;
  }).join("");

  // Tải và giải mã từng ảnh sau khi dựng danh sách.
  for (const wrapper of list.querySelectorAll("[data-medical-record]")) {
    const record = config.records.find(
      item => item.id === wrapper.dataset.medicalRecord
    );

    if (!record) continue;

    const images = Array.isArray(record.images) ? record.images : [];
    const imageElements = wrapper.querySelectorAll("[data-medical-image]");

    for (const img of imageElements) {
      const index = Number(img.dataset.medicalImage);
      const media = images[index];

      if (media) {
        await healthLoadMedicalImage(media, img, type);
      }
    }
  }
}


// Khởi tạo chức năng chọn và xem trước ảnh mới.
function healthSetupImagePreview(inputId, previewId) {
  const input = document.getElementById(inputId);
  if (!input) return;

  const type = inputId === "health-disease-images"
    ? "disease"
    : "visit";

  input.addEventListener("change", () => {
    const files = Array.from(input.files || []);

    files.forEach(file => {
      if (!file.type.startsWith("image/")) return;

      const item = {
        kind: "new",
        file,
        url: URL.createObjectURL(file)
      };

      healthPreviewUrls.add(item.url);
      healthPendingImages[type].push(item);

      healthAddMedicalPreview(type, item);
    });

    // Cho phép chọn lại cùng một tệp.
    input.value = "";
  });
}

// Trả về danh sách ảnh đang được giữ trong form.
// Không sử dụng URL Blob làm dữ liệu lưu Firestore.
function healthCollectPreview(previewId) {
  const type = previewId === "health-disease-preview"
    ? "disease"
    : "visit";

  return healthPendingImages[type].slice();
}

// Mở hồ sơ bệnh hoặc khám chữa bệnh để chỉnh sửa.
function healthEditMedicalRecord(type, recordId) {
  const config = healthMedicalConfig(type);

  const record = config.records.find(item => item.id === recordId);
  if (!record) return;

  if (!isVaultUnlocked() || !healthPrivateLoaded) {
    alert("Vui lòng mở khóa Vault trước khi chỉnh sửa.");
    return;
  }

  // Dọn form và ảnh xem trước của lần thao tác trước.
  healthResetForm(config.formId, config.previewId);
  healthClearMedicalImages(type);

  healthEditingMedicalId[type] = recordId;

  document.getElementById(config.dateId).value = record.date || "";
  document.getElementById(config.nameId).value = record.name || "";
  document.getElementById(config.notesId).value = record.notes || "";

  // Đưa ảnh cũ vào danh sách giữ lại.
  (record.images || []).forEach(media => {
    const item = {
      kind: "existing",
      media,
      url: null
    };

    healthPendingImages[type].push(item);

    // Tải ảnh cũ để hiển thị trong khu vực xem trước.
    downloadMedia(media)
      .then(blob => {
        if (
          !blob ||
          !isVaultUnlocked() ||
          healthEditingMedicalId[type] !== recordId ||
          !healthPendingImages[type].includes(item)
        ) {
          return;
        }

        item.url = URL.createObjectURL(blob);
        healthPreviewUrls.add(item.url);

        healthAddMedicalPreview(type, item);
      })
      .catch(error => {
        console.error("Không thể tải ảnh xem trước:", error);
      });
  });

  healthOpenForm(type);
}

// Xóa media đã lưu. Lỗi xóa media không làm mất bản ghi đã lưu.
async function healthDeleteMedicalMedia(media) {
  if (!media) return;

  try {
    await deleteMedia({
      category: media.category || "image",
      page: media.page || "health",
      publicId: media.publicId,
      secureUrl: media.secureUrl || media.url,
      encrypted: media.encrypted
    });
  } catch (error) {
    console.error("Không thể xóa ảnh Health trên Cloudinary:", error);
  }
}

// Lưu mới hoặc cập nhật hồ sơ bệnh / khám chữa bệnh.
function healthBindMedicalForm(type, signal) {
  const config = healthMedicalConfig(type);
  const form = document.getElementById(config.formId);

  if (!form) return;

  form.addEventListener("submit", async event => {
    event.preventDefault();

    if (healthMedicalSaving[type]) return;

    if (!healthPrivateLoaded || !healthCurrentUid || !isVaultUnlocked()) {
      alert("Dữ liệu chưa sẵn sàng hoặc Vault đang khóa.");
      return;
    }

    const date = document.getElementById(config.dateId).value;
    const name = document.getElementById(config.nameId).value.trim();
    const notes = document.getElementById(config.notesId).value.trim();

    if (!date || !name) {
      alert("Vui lòng nhập ngày và tên hồ sơ.");
      return;
    }

    const uid = healthCurrentUid;
const editingId = healthEditingMedicalId[type];

// Luôn lấy mảng hồ sơ hiện tại, không dùng config.records cũ.
const currentRecords = type === "disease"
  ? healthData.diseases
  : healthData.visits;

const oldRecords = currentRecords.slice();

const oldRecord = editingId
  ? currentRecords.find(item => item.id === editingId)
  : null;

    if (editingId && !oldRecord) {
      alert("Không tìm thấy hồ sơ cần chỉnh sửa.");
      return;
    }

    const oldImages = oldRecord
      ? (oldRecord.images || []).slice()
      : [];

    // Chỉ giữ lại các ảnh cũ còn nằm trong danh sách xem trước.
    const keptImages = healthPendingImages[type]
      .filter(item => item.kind === "existing")
      .map(item => item.media);

    const removedImages = oldImages.filter(
      oldMedia => !keptImages.includes(oldMedia)
    );

    const newFiles = healthPendingImages[type]
      .filter(item => item.kind === "new")
      .map(item => item.file);

    const uploadedMedia = [];

    healthMedicalSaving[type] = true;

    const submitButton = form.querySelector(
  `[data-health-save="${type}"]`
);

const originalButtonText = submitButton
  ? submitButton.textContent
  : "Lưu hồ sơ";

if (submitButton) {
  submitButton.disabled = true;
  submitButton.textContent = "Đang lưu…";
  submitButton.classList.add("is-saving");
}

    try {
      // Tải ảnh mới lên Cloudinary. Media được mã hóa bởi uploadMedia().
      for (const file of newFiles) {
        if (
          healthCurrentUid !== uid ||
          !isVaultUnlocked()
        ) {
          throw new Error("Phiên Vault đã thay đổi.");
        }

        const result = await uploadMedia(file, {
          category: "image",
          page: "health"
        });

        if (!result || result.success === false) {
          throw new Error("Tải ảnh lên không thành công.");
        }

        uploadedMedia.push(result);
      }

      if (
        healthCurrentUid !== uid ||
        !isVaultUnlocked()
      ) {
        throw new Error("Phiên Vault đã thay đổi. Không thể lưu hồ sơ.");
      }

      const record = {
        id: editingId || crypto.randomUUID(),
        date,
        name,
        notes,
        images: [...keptImages, ...uploadedMedia],
        updatedAt: new Date().toISOString()
      };

      // Lấy mảng dữ liệu HIỆN TẠI sau khi upload ảnh hoàn tất.
// Không dùng lại config.records vì có thể đã là tham chiếu cũ.
const targetRecords = type === "disease"
  ? healthData.diseases
  : healthData.visits;

if (editingId) {
  const index = targetRecords.findIndex(
    item => item.id === editingId
  );

  if (index < 0) {
    throw new Error("Hồ sơ đã thay đổi hoặc không còn tồn tại.");
  }

  targetRecords[index] = record;
} else {
  targetRecords.push({
    ...record,
    createdAt: new Date().toISOString()
  });
}

      // Lưu toàn bộ dữ liệu Health bằng cơ chế mã hóa hiện có.
      await healthSavePrivateData();

      // Chỉ xóa ảnh cũ sau khi bản ghi mới đã lưu thành công.
      for (const media of removedImages) {
        await healthDeleteMedicalMedia(media);
      }

      healthEditingMedicalId[type] = null;
      healthClearMedicalImages(type);
      healthResetForm(config.formId, config.previewId);
      healthCloseForm(type, true);

      await healthRenderMedicalList(type);

    } catch (error) {
      console.error("Lỗi lưu hồ sơ Health:", error);

      // Khôi phục dữ liệu trong bộ nhớ nếu lưu Firestore thất bại.
      if (healthCurrentUid === uid) {
        if (type === "disease") {
          healthData.diseases = oldRecords;
        } else {
          healthData.visits = oldRecords;
        }
      }

      // Dọn các ảnh mới đã tải lên nhưng chưa được lưu vào hồ sơ.
      for (const media of uploadedMedia) {
        await healthDeleteMedicalMedia(media);
      }

      alert(
        error.message ||
        "Không thể lưu hồ sơ. Vui lòng thử lại."
      );

      await healthRenderMedicalList(type);

    } finally {
      healthMedicalSaving[type] = false;

      if (submitButton) submitButton.disabled = false;
    }
  }, { signal });
}

// Xóa hồ sơ bệnh hoặc lịch sử khám chữa bệnh.
async function healthDeleteMedicalRecord(type, recordId) {
  const config = healthMedicalConfig(type);

  if (!healthPrivateLoaded || !isVaultUnlocked()) {
    alert("Vui lòng mở khóa Vault trước khi xóa.");
    return;
  }

  if (healthMedicalSaving[type]) return;

  const index = config.records.findIndex(
    item => item.id === recordId
  );

  if (index < 0) return;

  const record = config.records[index];

  if (!confirm(`Bạn có chắc muốn xóa "${record.name}" không?`)) {
    return;
  }

  const uid = healthCurrentUid;
  const oldRecords = config.records.slice();
  const removedImages = (record.images || []).slice();

  healthMedicalSaving[type] = true;

  try {
    // Xóa bản ghi khỏi dữ liệu trong bộ nhớ.
    config.records.splice(index, 1);

    // Lưu dữ liệu đã mã hóa trước.
    await healthSavePrivateData();

    // Chỉ sau khi lưu thành công mới xóa ảnh trên Cloudinary.
    for (const media of removedImages) {
      await healthDeleteMedicalMedia(media);
    }

    if (healthEditingMedicalId[type] === recordId) {
      healthEditingMedicalId[type] = null;
      healthClearMedicalImages(type);
      healthResetForm(config.formId, config.previewId);
      healthCloseForm(type, true);
    }

    await healthRenderMedicalList(type);

  } catch (error) {
    console.error("Lỗi xóa hồ sơ Health:", error);

    // Khôi phục danh sách nếu không lưu được.
    if (healthCurrentUid === uid) {
      if (type === "disease") {
        healthData.diseases = oldRecords;
      } else {
        healthData.visits = oldRecords;
      }
    }

    alert(error.message || "Không thể xóa hồ sơ.");

    await healthRenderMedicalList(type);

  } finally {
    healthMedicalSaving[type] = false;
  }
}

// Gắn nút Sửa và Xóa cho danh sách hồ sơ.
function healthBindMedicalList(type, signal) {
  const listId = type === "disease"
    ? "health-disease-list"
    : "health-visit-list";

  const list = document.getElementById(listId);
  if (!list) return;

  list.addEventListener("click", event => {
    const editButton = event.target.closest("[data-medical-edit]");
    const deleteButton = event.target.closest("[data-medical-delete]");

    if (editButton) {
      healthEditMedicalRecord(
        type,
        editButton.dataset.medicalEdit
      );
      return;
    }

    if (deleteButton) {
      healthDeleteMedicalRecord(
        type,
        deleteButton.dataset.medicalDelete
      );
    }
  }, { signal });
}

// =====================================================
// LÀM SẠCH FORM
// =====================================================

function healthResetForm(formId, previewId, revokePreview = true) {
  const form = document.getElementById(formId);
  const preview = previewId
    ? document.getElementById(previewId)
    : null;

  form?.reset();

  if (preview) {
    if (revokePreview) {
      preview.querySelectorAll("img").forEach(img => {
        if (healthPreviewUrls.has(img.src)) {
          URL.revokeObjectURL(img.src);
          healthPreviewUrls.delete(img.src);
        }
      });
    }

    preview.innerHTML = "";
  }

  const dateInput = form?.querySelector('input[type="date"]');
  if (dateInput) {
    dateInput.value = healthToday();
  }
const timeInput = form?.querySelector('input[type="time"]');

if (timeInput) {
  timeInput.value = healthCurrentTime();
}

}

// =====================================================
// GẮN SỰ KIỆN
// =====================================================

function healthBindEvents() {
  const signal = healthAbortController.signal;

  // Mở form huyết áp.
  document.getElementById("health-add-bp")
  ?.addEventListener("click", () => {
    healthEditingBpId = null;

    healthResetForm("health-bp-form");
    healthOpenForm("bp");
  }, { signal });

 // Mở form thêm bệnh tật.
document.getElementById("health-add-disease")
  ?.addEventListener("click", () => {
    healthEditingMedicalId.disease = null;

    healthClearMedicalImages("disease");

    healthResetForm(
      "health-disease-form",
      "health-disease-preview"
    );

    healthOpenForm("disease");
  }, { signal });

// Mở form thêm khám chữa bệnh.
document.getElementById("health-add-visit")
  ?.addEventListener("click", () => {
    healthEditingMedicalId.visit = null;

    healthClearMedicalImages("visit");

    healthResetForm(
      "health-visit-form",
      "health-visit-preview"
    );

    healthOpenForm("visit");
  }, { signal });

  // Đóng form bằng nút Hủy.
  document.querySelectorAll("[data-health-form-cancel]")
    .forEach(button => {
      button.addEventListener("click", () => {
        const type = button.dataset.healthFormCancel;
        healthCloseForm(type, true);
      }, { signal });
    });

// Đóng / mở lịch sử ghi nhận huyết áp
const historyToggle = document.getElementById(
  "health-bp-history-toggle"
);

historyToggle?.addEventListener("click", () => {
  const list = document.getElementById("health-bp-list");
  const icon = document.getElementById("health-bp-history-icon");

  if (!list || !icon) return;

  const isOpening = list.hidden;

  list.hidden = !isOpening;
  historyToggle.setAttribute("aria-expanded", String(isOpening));
  icon.textContent = isOpening ? "−" : "+";
});

  
  // Thêm mới hoặc cập nhật bản ghi huyết áp.
document.getElementById("health-bp-form")
  ?.addEventListener("submit", async event => {
    event.preventDefault();

    if (healthBpSaving) return;

    const systolic = Number(
      document.getElementById("health-systolic").value
    );

    const diastolic = Number(
      document.getElementById("health-diastolic").value
    );

    const pulse = Number(
      document.getElementById("health-pulse").value
    );

	const date = document.getElementById("health-bp-date").value;
	const time = document.getElementById("health-bp-time").value;

    const glucoseInput = document.getElementById("health-glucose");
    const glucoseRaw = glucoseInput?.value.trim() ?? "";
    const glucose = glucoseRaw === "" ? null : Number(glucoseRaw);

    if (
      !date ||
      !time ||
      !Number.isFinite(systolic) ||
      !Number.isFinite(diastolic) ||
      !Number.isFinite(pulse) ||
      systolic <= diastolic ||
      systolic < 1 ||
      diastolic < 1 ||
      pulse < 1 ||
      (
        glucoseRaw !== "" &&
        (!Number.isFinite(glucose) || glucose <= 0 || glucose > 50)
      )
    ) {
      alert("Vui lòng kiểm tra ngày, giờ đo và các chỉ số huyết áp, nhịp tim, đường huyết.");
      return;
    }

    if (!healthPrivateLoaded) {
      alert("Dữ liệu sức khỏe chưa tải xong. Vui lòng thử lại.");
      return;
    }

    if (!healthCurrentUid || !isVaultUnlocked()) {
      alert("Vui lòng đăng nhập và mở khóa Vault trước khi lưu.");
      return;
    }

    const oldRecords = [...healthData.bloodPressure];
    const now = Date.now();

    if (healthEditingBpId) {
      const index = healthData.bloodPressure.findIndex(
        item => item.id === healthEditingBpId
      );

      if (index < 0) {
        alert("Không tìm thấy bản ghi cần cập nhật.");
        return;
      }

      healthData.bloodPressure[index] = {
        ...healthData.bloodPressure[index],
        date,
	time,
        systolic,
        diastolic,
        pulse,
        glucose,
        updatedAt: now
      };
    } else {
      healthData.bloodPressure.push({
        id: crypto.randomUUID(),
        date,
	time,
        systolic,
        diastolic,
        pulse,
        glucose,
        createdAt: now,
        updatedAt: now
      });
    }

    healthBpSaving = true;

    const submitButton = event.currentTarget.querySelector(
      '[type="submit"]'
    );

    if (submitButton) submitButton.disabled = true;

    try {
      await healthSavePrivateData();

      healthEditingBpId = null;
      healthRenderBloodPressure();
      healthResetForm("health-bp-form");
      healthCloseForm("bp", false);
    } catch (error) {
      // Khôi phục dữ liệu nếu Firestore không lưu thành công.
      healthData.bloodPressure = oldRecords;

      console.error("Health lưu huyết áp lỗi:", error);
      alert("Lưu huyết áp thất bại. Dữ liệu cũ đã được giữ nguyên.");
      healthRenderBloodPressure();
    } finally {
  healthBpSaving = false;

  if (submitButton) {
    submitButton.disabled = false;
  }
}
  });

// Bắt sự kiện Sửa / Xóa trên danh sách huyết áp.
document.getElementById("health-bp-list")
  ?.addEventListener("click", async event => {
    const editButton = event.target.closest("[data-bp-edit]");
    const deleteButton = event.target.closest("[data-bp-delete]");

    // Mở bản ghi để chỉnh sửa.
    if (editButton) {
      const id = editButton.dataset.bpEdit;

      const record = healthData.bloodPressure.find(
        item => item.id === id
      );

      if (!record) return;

      	healthEditingBpId = id;
	healthResetForm("health-bp-form");
	document.getElementById("health-bp-date").value = record.date;
	document.getElementById("health-bp-time").value =
	record.time || "";

      document.getElementById("health-systolic").value = record.systolic;
      document.getElementById("health-diastolic").value = record.diastolic;
      document.getElementById("health-pulse").value = record.pulse;
      document.getElementById("health-glucose").value =
        record.glucose ?? "";

      healthOpenForm("bp");
      return;
    }

    // Xóa bản ghi.
    if (deleteButton) {
      const id = deleteButton.dataset.bpDelete;

      const record = healthData.bloodPressure.find(
        item => item.id === id
      );

      if (!record) return;

      if (!confirm("Bạn có chắc chắn muốn xóa lần đo huyết áp này?")) {
        return;
      }

      if (!healthPrivateLoaded || !isVaultUnlocked()) {
        alert("Vui lòng mở khóa Vault trước khi xóa.");
        return;
      }

      const oldRecords = [...healthData.bloodPressure];

      healthData.bloodPressure = healthData.bloodPressure.filter(
        item => item.id !== id
      );

      try {
        await healthSavePrivateData();
        healthRenderBloodPressure();
      } catch (error) {
        healthData.bloodPressure = oldRecords;

        console.error("Health xóa huyết áp lỗi:", error);
        alert("Xóa thất bại. Bản ghi đã được khôi phục.");
        healthRenderBloodPressure();
      }
    }
  });


  // Lưu hồ sơ bệnh tật và khám chữa bệnh qua Firestore mã hóa.
healthBindMedicalForm("disease", signal);
healthBindMedicalForm("visit", signal);

// Gắn sự kiện Sửa / Xóa cho hai danh sách.
healthBindMedicalList("disease", signal);
healthBindMedicalList("visit", signal);

// Khởi tạo xem trước ảnh mới.
healthSetupImagePreview(
  "health-disease-images",
  "health-disease-preview"
);
 

  healthSetupImagePreview(
    "health-visit-images",
    "health-visit-preview"
  );
}



/* =========================================================
   SMARTBOOK AI - HEALTH BLOOD PRESSURE ADAPTER
   AI chỉ thao tác trong trình duyệt.
   Không gửi dữ liệu Health đã giải mã lên Worker.
========================================================= */

function healthAIValidateDate(value) {
  const date = String(value || "").trim();

  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return false;

  const [year, month, day] = date.split("-").map(Number);

  const parsed = new Date(0);
  parsed.setUTCHours(0, 0, 0, 0);
  parsed.setUTCFullYear(year, month - 1, day);

  return (
    parsed.getUTCFullYear() === year &&
    parsed.getUTCMonth() === month - 1 &&
    parsed.getUTCDate() === day
  );
}

function healthAIFormatRecord(record) {
  return [
    `Ngày đo: ${record.date}`,
    `Giờ đo: ${record.time || "Chưa rõ giờ"}`,
    `Tâm thu: ${record.systolic} mmHg`,
    `Tâm trương: ${record.diastolic} mmHg`,
    `Nhịp tim: ${record.pulse} lần/phút`,
    `Đường huyết: ${record.glucose == null ? "Chưa ghi" : `${record.glucose} mmol/L`}`
  ].join("\n");
}

async function healthAIWaitUntilReady() {
  const started = Date.now();

  while (Date.now() - started < 12000) {
    if (
      healthCurrentUid &&
      auth.currentUser?.uid === healthCurrentUid &&
      healthPrivateLoaded &&
      isVaultUnlocked()
    ) {
      return true;
    }

    await new Promise(resolve => setTimeout(resolve, 100));
  }

  throw new Error(
    "Health chưa sẵn sàng. Anh kiểm tra đăng nhập và trạng thái mở khóa Vault."
  );
}

async function healthAIExecute(action, args = {}) {
    await healthAIWaitUntilReady();

  if (
    !healthCurrentUid ||
    auth.currentUser?.uid !== healthCurrentUid ||
    !isVaultUnlocked()
  ) {
    throw new Error("Phiên Vault không hợp lệ. Vui lòng mở khóa lại.");
  }

  // =====================================================
  // SMARTBOOK AI - LỊCH SỬ BỆNH TẬT / KHÁM CHỮA BỆNH
  // Dùng chung quy trình, tách riêng hai mảng dữ liệu.
  // =====================================================

  const medicalTypes = {
    disease: {
      actions: [
        "health_disease_search",
        "health_disease_add",
        "health_disease_update",
        "health_disease_delete"
      ],
      label: "lịch sử bệnh tật"
    },
    visit: {
      actions: [
        "health_visit_search",
        "health_visit_add",
        "health_visit_update",
        "health_visit_delete"
      ],
      label: "lịch sử khám chữa bệnh"
    }
  };

  const medicalType = action.startsWith("health_disease_")
    ? "disease"
    : action.startsWith("health_visit_")
      ? "visit"
      : null;

  if (medicalType) {
    const config = medicalTypes[medicalType];

    if (!config.actions.includes(action)) {
      throw new Error("Thao tác hồ sơ sức khỏe không hợp lệ.");
    }

    const getMedicalRecords = () => (
      medicalType === "disease"
        ? healthData.diseases
        : healthData.visits
    );

    const setMedicalRecords = value => {
      if (medicalType === "disease") {
        healthData.diseases = value;
      } else {
        healthData.visits = value;
      }
    };

    const validateMedicalDate = value => {
  const date = String(value || "").trim();

  const match = date.match(/^(\d{4})-(\d{2})-(\d{2})$/);

  if (!match) return false;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);

  const parsed = new Date(Date.UTC(year, month - 1, day));

  return (
    parsed.getUTCFullYear() === year &&
    parsed.getUTCMonth() === month - 1 &&
    parsed.getUTCDate() === day
  );
};

    const formatMedicalRecord = (record, index) => {
      return [
        `${index + 1}. ${record.name || "Chưa có tên"}`,
        `Ngày: ${record.date || "Chưa ghi"}`,
        `Nội dung: ${record.notes || "Chưa ghi"}`
      ].join("\n");
    };

    const findMedicalTarget = records => {
  const recordId = String(args.recordId || "").trim();
  const recordDate = String(args.recordDate || "").trim();

  // recordName là tên hồ sơ CŨ dùng để xác định đối tượng.
  // args.name được dành cho tên hồ sơ MỚI khi cập nhật.
  const recordName = String(args.recordName || "")
    .trim()
    .toLocaleLowerCase("vi");

  if (!recordId && !recordDate && !recordName) {
    throw new Error(
      "Anh vui lòng cung cấp ngày hoặc tên hồ sơ hiện tại để xác định chính xác hồ sơ cần sửa hoặc xóa."
    );
  }

  let matches = [...records];

  if (recordId) {
    matches = matches.filter(item => item.id === recordId);
  }

  if (recordDate) {
    if (!validateMedicalDate(recordDate)) {
      throw new Error("Ngày hồ sơ cần thao tác không hợp lệ.");
    }

    matches = matches.filter(item => item.date === recordDate);
  }

  if (recordName) {
    matches = matches.filter(item =>
      String(item.name || "")
        .trim()
        .toLocaleLowerCase("vi") === recordName
    );
  }

  if (matches.length > 1) {
    return {
      ambiguous: true,
      matches
    };
  }

  return {
    record: matches[0] || null
  };
};

    const records = getMedicalRecords();

    // TRA CỨU / DANH SÁCH
    if (action.endsWith("_search")) {
      let result = [...records];

      if (args.date) {
        if (!validateMedicalDate(args.date)) {
          throw new Error("Ngày tìm kiếm không hợp lệ.");
        }

        result = result.filter(item => item.date === args.date);
      }

      if (args.fromDate) {
        if (!validateMedicalDate(args.fromDate)) {
          throw new Error("Ngày bắt đầu không hợp lệ.");
        }

        result = result.filter(item => item.date >= args.fromDate);
      }

      if (args.toDate) {
        if (!validateMedicalDate(args.toDate)) {
          throw new Error("Ngày kết thúc không hợp lệ.");
        }

        result = result.filter(item => item.date <= args.toDate);
      }

      const keyword = String(
        args.keyword || args.name || ""
      ).trim().toLocaleLowerCase("vi");

      if (keyword) {
        result = result.filter(item => {
          const content = [
            item.name || "",
            item.notes || ""
          ].join(" ").toLocaleLowerCase("vi");

          return content.includes(keyword);
        });
      }

      result.sort((a, b) =>
        String(b.date || "").localeCompare(String(a.date || ""))
      );

      const limit = Math.min(
        Math.max(Number(args.limit) || 30, 1),
        100
      );

      result = result.slice(0, limit);

      if (!result.length) {
        return {
          ok: true,
          message: `Không tìm thấy hồ sơ phù hợp trong ${config.label}.`
        };
      }

      return {
        ok: true,
        message:
          `Tìm thấy ${result.length} hồ sơ trong ${config.label}:\n\n` +
          result.map(formatMedicalRecord).join("\n\n")
      };
    }

    // THÊM HỒ SƠ
    if (action.endsWith("_add")) {
      const date = String(args.date || "").trim();
      const name = String(args.name || "").trim();
      const notes = String(args.notes || "").trim();

      if (!validateMedicalDate(date)) {
        throw new Error("Anh vui lòng cung cấp ngày ghi nhận hồ sơ.");
      }

      if (!name) {
        throw new Error("Anh vui lòng cung cấp tên bệnh hoặc nội dung lần khám.");
      }

      const now = new Date().toISOString();

      const record = {
        id: crypto.randomUUID(),
        date,
        name,
        notes,
        images: [],
        createdAt: now,
        updatedAt: now
      };

      const oldRecords = [...records];

      setMedicalRecords([...records, record]);

      try {
        await healthSavePrivateData();
        await healthRenderMedicalList(medicalType);

        return {
          ok: true,
          message:
            `Đã thêm hồ sơ vào ${config.label}:\n\n` +
            formatMedicalRecord(record, 0)
        };
      } catch (error) {
        setMedicalRecords(oldRecords);
        await healthRenderMedicalList(medicalType);
        throw error;
      }
    }

    // XÁC ĐỊNH HỒ SƠ CẦN SỬA / XÓA
    if (
      action.endsWith("_update") ||
      action.endsWith("_delete")
    ) {
      const target = findMedicalTarget(records);

      if (target.ambiguous) {
        return {
          ok: false,
          message:
            `Có nhiều hồ sơ phù hợp trong ${config.label}. ` +
            "Anh vui lòng xác định rõ hồ sơ cần thao tác.",
          choices: target.matches.map(item => ({
            recordId: item.id,
            date: item.date,
            name: item.name,
            notes: item.notes || ""
          }))
        };
      }

      if (!target.record) {
        throw new Error(
          `Không tìm thấy hồ sơ cần thao tác trong ${config.label}.`
        );
      }

      const record = target.record;

      // SỬA HỒ SƠ
      if (action.endsWith("_update")) {
        const patch = {};

        if (Object.prototype.hasOwnProperty.call(args, "date")) {
          const date = String(args.date || "").trim();

          if (!validateMedicalDate(date)) {
            throw new Error("Ngày hồ sơ mới không hợp lệ.");
          }

          patch.date = date;
        }

        if (Object.prototype.hasOwnProperty.call(args, "name")) {
          const name = String(args.name || "").trim();

          if (!name) {
            throw new Error("Tên hồ sơ không được để trống.");
          }

          patch.name = name;
        }

        if (Object.prototype.hasOwnProperty.call(args, "notes")) {
          patch.notes = String(args.notes || "").trim();
        }

        if (!Object.keys(patch).length) {
          throw new Error("Anh chưa cung cấp nội dung cần sửa.");
        }

        const oldRecords = [...records];
        const updatedRecord = {
          ...record,
          ...patch,
          updatedAt: new Date().toISOString()
        };

        setMedicalRecords(
          records.map(item =>
            item.id === record.id ? updatedRecord : item
          )
        );

        try {
          await healthSavePrivateData();
          await healthRenderMedicalList(medicalType);

          return {
            ok: true,
            message:
              `Đã cập nhật hồ sơ trong ${config.label}:\n\n` +
              formatMedicalRecord(updatedRecord, 0)
          };
        } catch (error) {
          setMedicalRecords(oldRecords);
          await healthRenderMedicalList(medicalType);
          throw error;
        }
      }

      // XÓA HỒ SƠ: PHẢI CÓ XÁC NHẬN RÕ RÀNG
      if (action.endsWith("_delete")) {
        if (args.confirmed !== true) {
          return {
            ok: false,
            needsConfirmation: true,
            recordId: record.id,
            message:
              `Anh xác nhận xóa hồ sơ này trong ${config.label} nhé?\n\n` +
              formatMedicalRecord(record, 0)
          };
        }

        const oldRecords = [...records];
        const removedImages = [...(record.images || [])];

        setMedicalRecords(
          records.filter(item => item.id !== record.id)
        );

        try {
          // Lưu dữ liệu mã hóa trước khi xóa ảnh.
          await healthSavePrivateData();

          // Chỉ xóa ảnh sau khi lưu Firestore thành công.
          for (const media of removedImages) {
            await healthDeleteMedicalMedia(media);
          }

          await healthRenderMedicalList(medicalType);

          return {
            ok: true,
            message:
              `Đã xóa hồ sơ "${record.name}" khỏi ${config.label}.`
          };
        } catch (error) {
          setMedicalRecords(oldRecords);
          await healthRenderMedicalList(medicalType);
          throw error;
        }
      }
    }
  }

  const records = healthData.bloodPressure;

  // Tìm bản ghi theo ngày và các chỉ số nhận diện nếu được cung cấp.
  
function findTarget({ usePatchValues = true } = {}) {
  const recordDate = String(args.recordDate || args.date || "").trim();

  if (!healthAIValidateDate(recordDate)) {
    throw new Error(
      "Anh cho em biết ngày đo cần thao tác theo định dạng ngày/tháng/năm nhé."
    );
  }

  let matches = records.filter(item => item.date === recordDate);

  // Chỉ dùng chỉ số cũ để nhận diện bản ghi.
  // Khi sửa, systolic/diastolic là chỉ số MỚI,
  // không được dùng chúng để tìm bản ghi cũ.
  const targetSystolic =
    args.targetSystolic != null
      ? args.targetSystolic
      : usePatchValues
        ? args.systolic
        : null;

  const targetDiastolic =
    args.targetDiastolic != null
      ? args.targetDiastolic
      : usePatchValues
        ? args.diastolic
        : null;

  if (targetSystolic != null) {
    matches = matches.filter(
      item => Number(item.systolic) === Number(targetSystolic)
    );
  }

  if (targetDiastolic != null) {
    matches = matches.filter(
      item => Number(item.diastolic) === Number(targetDiastolic)
    );
  }

  if (matches.length > 1) {
    return {
      ambiguous: true,
      matches
    };
  }

  return {
    record: matches[0] || null
  };
}


  // Tìm kiếm lịch sử huyết áp.
  if (action === "health_bp_search") {
    let result = [...records];

    if (args.date) {
      if (!healthAIValidateDate(args.date)) {
        throw new Error("Ngày tìm kiếm không hợp lệ.");
      }

      result = result.filter(item => item.date === args.date);
    }

    if (args.fromDate) {
      if (!healthAIValidateDate(args.fromDate)) {
        throw new Error("Ngày bắt đầu không hợp lệ.");
      }

      result = result.filter(item => item.date >= args.fromDate);
    }

    if (args.toDate) {
      if (!healthAIValidateDate(args.toDate)) {
        throw new Error("Ngày kết thúc không hợp lệ.");
      }

      result = result.filter(item => item.date <= args.toDate);
    }

	result.sort((a, b) => {
  const dateCompare = b.date.localeCompare(a.date);

  if (dateCompare !== 0) return dateCompare;

  return String(b.time || "").localeCompare(
    String(a.time || "")
  );
});

    const limit = Math.min(
      Math.max(Number(args.limit) || 20, 1),
      100
    );

    result = result.slice(0, limit);

    if (!result.length) {
      return {
        ok: true,
        message: "Không tìm thấy bản ghi huyết áp phù hợp."
      };
    }

    return {
      ok: true,
      message:
        `Tìm thấy ${result.length} bản ghi huyết áp:\n\n` +
        result.map(healthAIFormatRecord).join("\n\n")
    };
  }

  // Thêm bản ghi huyết áp.
  if (action === "health_bp_add") {
    const date = String(args.date || "").trim();

    const systolic = Number(args.systolic);
    const diastolic = Number(args.diastolic);
    const pulse = Number(args.pulse);

    const glucose =
      args.glucose == null || args.glucose === ""
        ? null
        : Number(args.glucose);

    if (!healthAIValidateDate(date)) {
      throw new Error("Anh vui lòng cho biết ngày đo huyết áp.");
    }

    if (
      !Number.isFinite(systolic) ||
      !Number.isFinite(diastolic) ||
      !Number.isFinite(pulse) ||
      systolic <= diastolic ||
      systolic < 1 ||
      diastolic < 1 ||
      pulse < 1 ||
      (
        glucose !== null &&
        (!Number.isFinite(glucose) || glucose <= 0 || glucose > 50)
      )
    ) {
      throw new Error(
        "Các chỉ số chưa hợp lệ. Anh kiểm tra lại tâm thu, tâm trương, nhịp tim và đường huyết."
      );
    }

    const now = Date.now();

const time = String(args.time || "").trim();

if (!time) {
  throw new Error(
    "AI chưa xác định được giờ đo. Vui lòng thử lại hoặc nhập giờ đo theo định dạng HH:mm."
  );
}

if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(time)) {
  throw new Error("Giờ đo không hợp lệ.");
}

    const record = {
      id: crypto.randomUUID(),
      date,
      time,
      systolic,
      diastolic,
      pulse,
      glucose,
      createdAt: now,
      updatedAt: now
    };

    records.push(record);

    try {
      await healthSavePrivateData();
      healthRenderBloodPressure();

      return {
        ok: true,
        message: `Đã lưu bản ghi huyết áp:\n\n${healthAIFormatRecord(record)}`
      };
    } catch (error) {
      healthData.bloodPressure = records.filter(
        item => item.id !== record.id
      );

      healthRenderBloodPressure();
      throw error;
    }
  }

  // Sửa bản ghi huyết áp.
  if (action === "health_bp_update") {
    const target = findTarget({ usePatchValues: false });

    if (target.ambiguous) {
      return {
        ok: false,
        message:
          "Ngày này có nhiều lần đo. Anh cần xác định thêm chỉ số tâm thu hoặc tâm trương để em chọn đúng bản ghi.",
        choices: target.matches.map(item => ({
          date: item.date,
          systolic: item.systolic,
          diastolic: item.diastolic,
          pulse: item.pulse
        }))
      };
    }

    if (!target.record) {
      throw new Error("Không tìm thấy bản ghi huyết áp cần sửa.");
    }

    const record = target.record;
    const oldRecord = { ...record };
    const patch = {};

    ["date", "time", "systolic", "diastolic", "pulse", "glucose"].forEach(key => {
      if (Object.prototype.hasOwnProperty.call(args, key)) {
        patch[key] = args[key];
      }
    });

    if (!Object.keys(patch).length) {
      throw new Error("Anh chưa cho biết thông tin nào cần sửa.");
    }

    if (patch.date !== undefined) {
      if (!healthAIValidateDate(patch.date)) {
        throw new Error("Ngày đo mới không hợp lệ.");
      }
    }

    const next = {
      ...record,
      ...patch,
      updatedAt: Date.now()
    };

if (
  patch.time !== undefined &&
  !/^([01]\d|2[0-3]):[0-5]\d$/.test(String(patch.time))
) {
  throw new Error("Giờ đo mới không hợp lệ.");
}

    next.systolic = Number(next.systolic);
    next.diastolic = Number(next.diastolic);
    next.pulse = Number(next.pulse);

    next.glucose =
      next.glucose == null || next.glucose === ""
        ? null
        : Number(next.glucose);

    if (
      !Number.isFinite(next.systolic) ||
      !Number.isFinite(next.diastolic) ||
      !Number.isFinite(next.pulse) ||
      next.systolic <= next.diastolic ||
      next.systolic < 1 ||
      next.diastolic < 1 ||
      next.pulse < 1 ||
      (
        next.glucose !== null &&
        (!Number.isFinite(next.glucose) || next.glucose <= 0 || next.glucose > 50)
      )
    ) {
      throw new Error("Thông tin sau khi sửa không hợp lệ.");
    }

    Object.assign(record, next);

    try {
      await healthSavePrivateData();
      healthRenderBloodPressure();

      return {
        ok: true,
        message: `Đã cập nhật bản ghi:\n\n${healthAIFormatRecord(record)}`
      };
    } catch (error) {
      Object.assign(record, oldRecord);
      healthRenderBloodPressure();
      throw error;
    }
  }

  // Xóa bản ghi huyết áp.
  if (action === "health_bp_delete") {
    const target = findTarget();

    if (target.ambiguous) {
      return {
        ok: false,
        message:
          "Ngày này có nhiều lần đo. Anh cần xác định thêm tâm thu hoặc tâm trương để tránh xóa nhầm.",
        choices: target.matches.map(item => ({
          date: item.date,
          systolic: item.systolic,
          diastolic: item.diastolic,
          pulse: item.pulse
        }))
      };
    }

    if (!target.record) {
      throw new Error("Không tìm thấy bản ghi huyết áp cần xóa.");
    }

    const oldRecords = [...records];

    healthData.bloodPressure = records.filter(
      item => item.id !== target.record.id
    );

    try {
      await healthSavePrivateData();
      healthRenderBloodPressure();

      return {
        ok: true,
        message:
          `Đã xóa bản ghi ngày ${target.record.date} ` +
          `(${target.record.systolic}/${target.record.diastolic} mmHg).`
      };
    } catch (error) {
      healthData.bloodPressure = oldRecords;
      healthRenderBloodPressure();
      throw error;
    }
  }

  throw new Error("Health chưa hỗ trợ thao tác huyết áp này.");
}


// =====================================================
// KHỞI TẠO TRANG
// =====================================================

export function initPage() {
  if (healthInitialized) return;

  healthInitialized = true;
  healthAbortController = new AbortController();
window.smartbookHealthAI = {
  ready: healthAIWaitUntilReady,
  execute: healthAIExecute
};

  healthBindEvents();

  healthRenderBloodPressure();
  healthRenderMedicalList("disease");
  healthRenderMedicalList("visit");

// Theo dõi tài khoản và tải dữ liệu Person + Health.
healthAuthUnsubscribe = onAuthStateChanged(auth, async user => {
  healthCurrentUid = user?.uid || null;
  healthPrivateLoaded = false;

  healthResetPersonProfile();

  if (!user) {
    healthData.bloodPressure = [];
    healthData.diseases = [];
    healthData.visits = [];
    healthRenderBloodPressure();
    healthRenderMedicalList("disease");
    healthRenderMedicalList("visit");
    return;
  }

  if (!isVaultUnlocked()) return;

  try {
    await healthLoadPersonProfile(user.uid);
    await healthLoadPrivateData(user.uid);
  } catch (error) {
    console.error("Health tải dữ liệu lỗi:", error);
    healthPrivateLoaded = false;
    alert("Không thể tải hồ sơ sức khỏe. Vui lòng kiểm tra trạng thái Vault.");
  }
});

// Khi Vault khóa, xóa ngay dữ liệu hồ sơ đã giải mã.
healthVaultUnsubscribe = onVaultLocked(() => {
  // Xóa dữ liệu đã giải mã khỏi bộ nhớ khi Vault khóa.
  healthResetPersonProfile();

  healthData.bloodPressure = [];
  healthData.diseases = [];
  healthData.visits = [];

  healthPrivateLoaded = false;
  healthEditingBpId = null;

  healthRenderBloodPressure();
  healthRenderMedicalList("disease");
  healthRenderMedicalList("visit");

  // Thu hồi URL ảnh đã giải mã nếu có.
  healthPreviewUrls.forEach(url => URL.revokeObjectURL(url));
  healthPreviewUrls.clear();
});
// Thu hồi URL ảnh đã giải mã của hai danh sách.
["disease", "visit"].forEach(type => {
  healthSavedImageUrls[type].forEach(url => {
    URL.revokeObjectURL(url);
  });

  healthSavedImageUrls[type].clear();

  healthClearMedicalImages(type);
  healthEditingMedicalId[type] = null;
});
}

// =====================================================
// HỦY KHỞI TẠO KHI RỜI TRANG
// =====================================================

export function destroyPage() {
  if (!healthInitialized) return;

  healthAbortController?.abort();
  healthAbortController = null;

  healthCloseAllForms();

  // Thu hồi URL ảnh tạm khi rời trang.
  healthPreviewUrls.forEach(url => {
    URL.revokeObjectURL(url);
  });

  healthPreviewUrls.clear();
  if (window.smartbookHealthAI?.execute === healthAIExecute) {
  delete window.smartbookHealthAI;
}
  healthInitialized = false;
// Hủy theo dõi tài khoản.
if (healthAuthUnsubscribe) {
  healthAuthUnsubscribe();
  healthAuthUnsubscribe = null;
}

// Hủy theo dõi trạng thái Vault.
if (typeof healthVaultUnsubscribe === "function") {
  healthVaultUnsubscribe();
  healthVaultUnsubscribe = null;
}

// Thu hồi ảnh và xóa thông tin hồ sơ khỏi giao diện.
healthCurrentUid = null;
healthResetPersonProfile();
}