import { auth, rtdb } from "../../js/firebase-config.js";
import { ref, onValue, set, get, update, remove} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-database.js";
import { onAuthStateChanged} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-auth.js";
import { uploadMedia, downloadMedia, deleteMedia} from "../../js/media-api.js";
import { getVaultKey, recordVaultActivity, isVaultUnlocked, onVaultLocked} from "../../scripts/vault-session.js";

let workTasks = [];
let workTopics = [];
let workActiveTopic = "all";
let workEditingId = null;
let workAbortController = null;
let workObjectUrls = [];
let workAuthUnsubscribe = null;
let workAccessUnsubscribe = null;
let workDataUnsubscribe = null;
let workCurrentUid = null;
let workAttachmentsToDelete = [];

// =========================================================
// WORK - TRẠNG THÁI VAULT VÀ E2EE
// =========================================================

let workVaultUnsubscribe = null;
let workMediaObjectUrls = [];
let workRealtimeGeneration = 0;
let workVaultLocked = true;
let workRefreshAfterUnlockHandler = null;
let workAccessGranted = false;

// Hàng đợi lưu từng công việc để tránh các lần cập nhật liên tiếp
// ghi đè dữ liệu của nhau.
let workTaskSaveQueues = new Map();

// Theo dõi các lần ghi Work từ thiết bị hiện tại.
// Ngăn RTDB tải lại toàn bộ giao diện khi nhận lại chính dữ liệu vừa ghi.
let workLocalWriteEchoes = new Map();

const WORK_CRYPTO_VERSION = 1;
const WORK_CRYPTO_ALGORITHM = "AES-256-GCM";

// Chuyển dữ liệu nhị phân sang Base64 để lưu trong RTDB.
function workToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;

  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(
      ...bytes.subarray(i, i + chunkSize)
    );
  }

  return btoa(binary);
}

// Chuyển Base64 về Uint8Array.
function workFromBase64(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

// Tạo khóa AES-GCM riêng cho từng bản ghi.
// Master Key là HKDF CryptoKey không thể export.
async function workDeriveRecordKey(
  masterKey,
  salt,
  uid,
  recordId,
  recordType
) {
  const info = new TextEncoder().encode(
    `SMARTBOOK|WORK|${WORK_CRYPTO_VERSION}|${uid}|${recordId}|${recordType}`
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

// Mã hóa dữ liệu riêng tư của một công việc hoặc danh mục.
async function workEncryptRecord(
  payload,
  uid,
  recordId,
  recordType
) {
  const masterKey = getVaultKey();

  const salt = crypto.getRandomValues(
    new Uint8Array(32)
  );

  const iv = crypto.getRandomValues(
    new Uint8Array(12)
  );

  const key = await workDeriveRecordKey(
    masterKey,
    salt,
    uid,
    recordId,
    recordType
  );

  // AAD ràng buộc ciphertext với UID, trang, ID và loại bản ghi.
  const aad = new TextEncoder().encode(
    JSON.stringify({
      app: "SMARTBOOK",
      page: "work",
      uid,
      recordId,
      recordType,
      version: WORK_CRYPTO_VERSION
    })
  );

  // Không lưu Blob URL tạm vào dữ liệu.
  const plaintext = new TextEncoder().encode(
    JSON.stringify(payload, (key, value) => {
      if (
        key === "displayUrl" ||
        key === "displayError"
      ) {
        return undefined;
      }

      return value;
    })
  );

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

  recordVaultActivity();

  return {
    encrypted: true,
    version: WORK_CRYPTO_VERSION,
    algorithm: WORK_CRYPTO_ALGORITHM,
    keyDerivation: "HKDF-SHA-256",
    salt: workToBase64(salt),
    iv: workToBase64(iv),
    ciphertext: workToBase64(
      new Uint8Array(ciphertext)
    )
  };
}

// Giải mã bản ghi Work.
async function workDecryptRecord(
  envelope,
  uid,
  recordId,
  recordType
) {
  if (
    !envelope?.encrypted ||
    envelope.version !== WORK_CRYPTO_VERSION ||
    envelope.algorithm !== WORK_CRYPTO_ALGORITHM ||
    envelope.keyDerivation !== "HKDF-SHA-256"
  ) {
    throw new Error("WORK_ENVELOPE_INVALID");
  }

  const masterKey = getVaultKey();

  const salt = workFromBase64(envelope.salt);
  const iv = workFromBase64(envelope.iv);

  const key = await workDeriveRecordKey(
    masterKey,
    salt,
    uid,
    recordId,
    recordType
  );

  const aad = new TextEncoder().encode(
    JSON.stringify({
      app: "SMARTBOOK",
      page: "work",
      uid,
      recordId,
      recordType,
      version: WORK_CRYPTO_VERSION
    })
  );

  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
      tagLength: 128
    },
    key,
    workFromBase64(envelope.ciphertext)
  );

  recordVaultActivity();

  return JSON.parse(
    new TextDecoder().decode(plaintext)
  );
}

// Kiểm tra Vault trước khi đọc hoặc ghi dữ liệu Work.
function workRequireUnlocked(showMessage = true) {
  const unlocked = isVaultUnlocked();

  if (!unlocked && showMessage) {
    workShowMessage(
      "Két bảo mật đang khóa. Vui lòng mở két để tiếp tục."
    );
  }

  workVaultLocked = !unlocked;

  return unlocked;
}

// Thu hồi các Blob URL media đã giải mã.
function workRevokeMediaObjectUrls() {
  workMediaObjectUrls.forEach(url => {
    URL.revokeObjectURL(url);
  });

  workMediaObjectUrls = [];
}

// Tải và giải mã media trước khi hiển thị.
// Không đưa URL ciphertext .sbenc trực tiếp vào trình duyệt.
// Tải và giải mã media trước khi hiển thị.
// Bổ sung category và page theo nhóm lưu trữ của Work.
async function workPrepareTaskMedia(task, generation) {
  const groups = [
    { field: "images", category: "image" },
    { field: "videos", category: "video" },
    { field: "files", category: "file" }
  ];

  for (const day of task.days || []) {
    for (const group of groups) {
      for (const media of day[group.field] || []) {
        media.displayUrl = "";
        delete media.displayError;

        if (
          !media.publicId &&
          !media.secureUrl &&
          !media.url
        ) {
          continue;
        }

        try {
          // Media API bắt buộc có category và page.
          const mediaForDownload = {
            ...media,
            category: group.category,
            page: "work"
          };

          const blob = await downloadMedia(mediaForDownload);

          // Không sử dụng kết quả nếu Vault đã khóa
          // hoặc dữ liệu thuộc một lần đồng bộ cũ.
          if (
            generation !== workRealtimeGeneration ||
            !isVaultUnlocked()
          ) {
            return task;
          }

          const objectUrl = URL.createObjectURL(blob);

          workMediaObjectUrls.push(objectUrl);
          media.displayUrl = objectUrl;

        } catch (error) {
          if (
            generation !== workRealtimeGeneration ||
            !isVaultUnlocked()
          ) {
            return task;
          }

          console.error(
            "[Smartbook Work] Không thể giải mã media:",
            media.publicId || media.name,
            error
          );

          media.displayError = true;
        }
      }
    }
  }

  return task;
}

// Xóa dữ liệu rõ khỏi bộ nhớ và DOM khi Vault khóa.
function workHandleVaultLocked() {
  workVaultLocked = true;
  workRealtimeGeneration++;

  workTasks = [];
  workTopics = [];
  workAttachmentsToDelete = [];
  workTaskSaveQueues.clear();

  workRevokeObjectUrls();
  workRevokeMediaObjectUrls();

  const modal = document.querySelector("#work-modal");
  const form = document.querySelector("#work-task-form");
  const dayList = document.querySelector("#work-day-list");

  if (modal) {
    modal.classList.remove("show");
    modal.setAttribute("aria-hidden", "true");
  }

  if (form) form.reset();
  if (dayList) dayList.innerHTML = "";

  const titleInput = document.querySelector("#work-task-title");
  const topicSelect = document.querySelector("#work-task-topic");
  const statusSelect = document.querySelector("#work-task-status");

  if (titleInput) titleInput.value = "";
  if (topicSelect) topicSelect.value = "";
  if (statusSelect) statusSelect.value = "pending";

  modal?.querySelectorAll("[data-day-content]").forEach(editor => {
    editor.innerHTML = "";
  });

  document.body.style.overflow = "";

  workEditingId = null;
  workSetOperationStatus("", false);
  workRenderAll();

  const timeline = document.querySelector("#work-timeline");

  if (timeline) {
    timeline.innerHTML = `
      <div class="work-empty-state">
        <h3>Két bảo mật đang khóa</h3>
        <p>Mở két để xem dữ liệu công việc.</p>
      </div>
    `;
  }
}

const workStatusLabels = {
  pending: "Chưa thực hiện",
  progress: "Đang thực hiện",
  completed: "Đã hoàn thành"
};

function workEscape(value = "") {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

function workMakeId() {
  return `work-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function workToday() {
  const date = new Date();
  const offset = date.getTimezoneOffset();
  return new Date(date.getTime() - offset * 60000).toISOString().slice(0, 10);
}

function workShowMessage(message) {
  if (typeof window.showToast === "function") {
    window.showToast(message);
    return;
  }

  alert(message);
}


function workSetOperationStatus(message = "", busy = false) {
  const status = document.querySelector("#work-operation-status");
  const saveButton = document.querySelector("#work-modal-save");

  if (status) {
    status.textContent = message;
    status.style.display = message ? "inline-block" : "none";
    status.style.color = message.includes("lỗi")
      ? "#dc2626"
      : "#2563eb";
  }

  if (saveButton) {
    saveButton.disabled = busy;
    saveButton.textContent = busy ? "Đang xử lý..." : "Lưu công việc";
  }
}


function workGetDayTemplate() {
  const template = document.querySelector("#work-day-template");
  return template.content.firstElementChild.cloneNode(true);
}

function workCreateDay(data = {}) {
  const day = workGetDayTemplate();

  // Trạng thái hoàn thành riêng của ngày
  const completion = document.createElement("label");
  completion.className = "work-day-completion-editor";
  completion.innerHTML = `
    <input
      type="checkbox"
      data-day-completed
      ${data.completed === true ? "checked" : ""}
    >
        <span data-day-completion-label>
      ${data.completed === true ? "Đã hoàn thành" : "Chưa hoàn thành"}
    </span>
  `;

  day.prepend(completion);

  day.querySelector("[data-day-date]").value = data.date || workToday();
  day.querySelector("[data-day-content]").innerHTML = data.content || "";
  workRestoreDayAttachments(day, data);

  if (Array.isArray(data.links)) {
    data.links.forEach(link => workRenderLink(day, link.title, link.url));
  }

  return day;
}

function workOpenModal(taskId = null) {
  if (!workRequireUnlocked()) return;
  const modal = document.querySelector("#work-modal");
  const form = document.querySelector("#work-task-form");
  const title = document.querySelector("#work-modal-title");
  const dayList = document.querySelector("#work-day-list");

  if (!modal || !form || !dayList) return;

  workEditingId = taskId;
  form.reset();
  dayList.innerHTML = "";
  workRevokeObjectUrls();
  workAttachmentsToDelete = [];

  const task = taskId ? workTasks.find(item => item.id === taskId) : null;

  title.textContent = task ? "CHỈNH SỬA CÔNG VIỆC" : "THÊM CÔNG VIỆC MỚI";
  document.querySelector("#work-task-title").value = task?.title || "";
  document.querySelector("#work-task-topic").value = task?.topicId || "";
  document.querySelector("#work-task-status").value = task?.status || "pending";

  if (task?.days?.length) {
    task.days.forEach(day => dayList.appendChild(workCreateDay(day)));
  } else {
    dayList.appendChild(workCreateDay());
  }

  modal.classList.add("show");
  modal.setAttribute("aria-hidden", "false");
  document.body.style.overflow = "hidden";
  document.querySelector("#work-task-title").focus();
}

function workCloseModal() {
  const modal = document.querySelector("#work-modal");
  if (!modal) return;

  modal.classList.remove("show");
  modal.setAttribute("aria-hidden", "true");
  document.body.style.overflow = "";
  workRevokeObjectUrls();
  workEditingId = null;
}

function workRevokeObjectUrls() {
  workObjectUrls.forEach(url => URL.revokeObjectURL(url));
  workObjectUrls = [];
}


async function workAddTopic() {
  const user = auth.currentUser;

  if (!user || user.uid !== workCurrentUid) {
    workShowMessage("Vui lòng đăng nhập và kiểm tra quyền Work.");
    return;
  }

  if (!workRequireUnlocked()) return;

  const name = prompt("Nhập tên danh mục công việc:");

  if (!name || !name.trim()) return;
  if (!workRequireUnlocked()) return;

  const cleanName = name.trim();

  if (
    workTopics.some(
      topic => topic.name.toLowerCase() === cleanName.toLowerCase()
    )
  ) {
    workShowMessage("Danh mục này đã tồn tại.");
    return;
  }

  const topic = {
    id: workMakeId(),
    name: cleanName,
    createdAt: Date.now()
  };

  try {
    const content = await workEncryptRecord(
      { name: topic.name },
      user.uid,
      topic.id,
      "topic"
    );

    if (!workRequireUnlocked()) {
      throw new Error("VAULT_LOCKED");
    }

    await set(
      ref(rtdb, `work/${user.uid}/topics/${topic.id}`),
      {
        id: topic.id,
        createdAt: topic.createdAt,
        content
      }
    );

    recordVaultActivity();

    document.querySelector("#work-task-topic").value = topic.id;

    workShowMessage("Đã lưu danh mục an toàn.");

  } catch (error) {
    console.error(
      "[Smartbook Work] Lỗi thêm danh mục:",
      error
    );

    workShowMessage(
      "Không thể lưu danh mục. Kiểm tra trạng thái két và thử lại."
    );
  }
}



async function workDeleteTopic(topicId) {
  if (!workRequireUnlocked()) return;
  const user = auth.currentUser;

  if (!user || user.uid !== workCurrentUid) {
    workShowMessage("Vui lòng đăng nhập và kiểm tra quyền Work.");
    return;
  }

  const topic = workTopics.find(item => item.id === topicId);
  if (!topic) return;

  if (workTasks.some(task => task.topicId === topicId)) {
    workShowMessage(
      "Danh mục đang có công việc. Vui lòng chuyển các công việc sang danh mục khác trước khi xóa."
    );
    return;
  }

  if (!confirm(`Xóa danh mục "${topic.name}"?`)) return;
  if (!workRequireUnlocked()) return;
  try {
    const topicRef = ref(
      rtdb,
      `work/${user.uid}/topics/${topicId}`
    );

    await remove(topicRef);
    recordVaultActivity();
    workTopics = workTopics.filter(item => item.id !== topicId);

    if (workActiveTopic === topicId) {
      workActiveTopic = "all";
    }

    workRenderTopics();
    workRenderTasks();
    workRenderStatistics();

    workShowMessage("Đã xóa danh mục.");

  } catch (error) {
    console.error("[Smartbook Work] Lỗi xóa danh mục:", error);
    workShowMessage("Không thể xóa danh mục. Vui lòng thử lại.");
  }
}



function workRenderTopics() {
  const list = document.querySelector("#work-topic-list");
  const select = document.querySelector("#work-task-topic");

  if (!list || !select) return;

  // Lưu trạng thái ẩn/hiện trước khi render lại.
  const isCollapsed = list.dataset.collapsed === "true";

  list.innerHTML = `
    <button type="button"
      class="work-topic-item ${workActiveTopic === "all" ? "active" : ""}"
      data-topic="all">

      <span class="work-topic-symbol">▦</span>
      <span>Tất cả công việc</span>
      <b>${workTasks.length}</b>

      <span
        class="work-topic-arrow"
        id="work-topic-arrow"
        title="Ẩn/hiện danh mục">
        ${isCollapsed ? "▶" : "▼"}
      </span>
    </button>

    <div id="work-topic-children" ${isCollapsed ? "hidden" : ""}>
      ${workTopics.map(topic => {
        const count = workTasks.filter(
          task => task.topicId === topic.id
        ).length;

        return `
          <div class="work-topic-item-wrap">
            <button type="button"
              class="work-topic-item ${workActiveTopic === topic.id ? "active" : ""}"
              data-topic="${workEscape(topic.id)}">
              <span class="work-topic-symbol">▧</span>
              <span>${workEscape(topic.name)}</span>
              <b>${count}</b>
            </button>

            <button type="button"
              class="work-topic-delete"
              data-delete-topic="${workEscape(topic.id)}"
              title="Xóa danh mục">×</button>
          </div>
        `;
      }).join("")}
    </div>
  `;

  select.innerHTML = `
    <option value="">Chọn danh mục</option>
    ${workTopics.map(topic => `
      <option value="${workEscape(topic.id)}">${workEscape(topic.name)}</option>
    `).join("")}
  `;
}


function workRenderStatistics() {
  const statistics = {
    "#work-total-count": workTasks.length,
    "#work-progress-count": workTasks.filter(
      task => task.status === "progress"
    ).length,
    "#work-completed-count": workTasks.filter(
      task => task.status === "completed"
    ).length,
    "#work-topic-count": workTopics.length,
    "#work-topic-all-count": workTasks.length
  };

  Object.entries(statistics).forEach(([selector, value]) => {
    const element = document.querySelector(selector);

    // Chỉ cập nhật khi phần tử thực sự tồn tại
    if (element) {
      element.textContent = value;
    }
  });
}

function workGetFilteredTasks() {
  const search = document.querySelector("#work-search-input").value.trim().toLowerCase();
  const status = document.querySelector("#work-status-filter").value;
  const sort = document.querySelector("#work-sort-filter").value;

  let result = workTasks.filter(task => {
    const matchesTopic = workActiveTopic === "all" || task.topicId === workActiveTopic;
    const matchesStatus = status === "all" || task.status === status;
    const matchesSearch = !search || task.title.toLowerCase().includes(search);
    return matchesTopic && matchesStatus && matchesSearch;
  });

  if (sort === "newest") result.sort((a, b) => b.updatedAt - a.updatedAt);
  if (sort === "oldest") result.sort((a, b) => a.updatedAt - b.updatedAt);
  if (sort === "name") result.sort((a, b) => a.title.localeCompare(b.title, "vi"));

  return result;
}

function workRenderTasks() {
  const container = document.querySelector("#work-timeline");
  const resultCount = document.querySelector("#work-result-count");

  if (!container || !resultCount) return;

  const tasks = workGetFilteredTasks();

  resultCount.textContent = `${tasks.length} công việc`;

  if (!tasks.length) {
    container.innerHTML = `
      <div class="work-empty-state">
        <div class="work-empty-icon">▤</div>
        <h3>${workTasks.length ? "Không tìm thấy công việc" : "Chưa có công việc nào"}</h3>
        <p>${workTasks.length ? "Thử thay đổi từ khóa hoặc bộ lọc." : "Bắt đầu bằng cách tạo một công việc mới hoặc thêm danh mục."}</p>
        ${workTasks.length ? "" : `
          <button type="button" class="work-primary-btn" id="work-empty-create-btn">
            ＋ Tạo công việc đầu tiên
          </button>
        `}
      </div>
    `;
    return;
  }

  container.innerHTML = tasks.map(task => {
    const topic = workTopics.find(item => item.id === task.topicId);
    const days = task.days || [];

    return `
      <article class="work-task-card" data-task-card="${workEscape(task.id)}">
        <div class="work-task-card-header">
          <button type="button" class="work-task-expand" data-expand-task="${workEscape(task.id)}">
            <span class="work-task-chevron">▶</span>
            <span>
              <span class="work-task-title">${workEscape(task.title)}</span>
              <span class="work-task-category">${workEscape(topic?.name || "Chưa phân loại")} · ${days.length} ngày cập nhật</span>
            </span>
          </button>
          <span class="work-status ${task.status}">${workStatusLabels[task.status] || workStatusLabels.pending}</span>
          <div class="work-task-actions">
            <button type="button" data-edit-task="${workEscape(task.id)}">Sửa</button>
            <button type="button" data-delete-task="${workEscape(task.id)}">Xóa</button>
          </div>
        </div>

        <div class="work-task-details">
          ${days.length ? days.map((day, index) => `
            <div class="work-task-day ${day.completed ? "completed" : ""}">
              <label class="work-day-completion">
                <input
                  type="checkbox"
                  data-complete-day
                  data-task-id="${workEscape(task.id)}"
                  data-day-index="${index}"
                  ${day.completed ? "checked" : ""}
                >
                <span class="work-day-completion-date">
                  ${workEscape(day.date || "")}
                </span>
                <span class="work-day-completion-label">
                  ${day.completed ? "Đã hoàn thành" : "Chưa hoàn thành"}
                </span>
              </label>

              <div class="work-task-day-content">${day.content || ""}</div>
              ${workRenderSavedAttachments(day)}
            </div>
          `).join("") : `<p class="work-no-day">Chưa có tiến trình theo ngày.</p>`}
        </div>
      </article>
    `;
  }).join("");
}


function workRenderSavedAttachments(day) {
  const items = [];

  // Hiển thị hình ảnh đã lưu.
  (day.images || []).forEach(item => {
    if (item.displayUrl || (!item.encrypted && item.url)) {
      items.push(
        `<img src="${workEscape(item.displayUrl || item.url)}" alt="">`
      );
    }
  });

  // Hiển thị video đã lưu.
  (day.videos || []).forEach(item => {
    if (item.displayUrl || (!item.encrypted && item.url)) {
      items.push(
        `<video src="${workEscape(item.displayUrl || item.url)}" controls></video>`
      );
    }
  });

  // Hiển thị tệp đính kèm đã lưu.
  (day.files || []).forEach(item => {
    if (!(item.displayUrl || (!item.encrypted && item.url))) return;

    items.push(`
      <p>
        📎
        <a
          href="${workEscape(item.displayUrl || item.url)}"
          target="_blank"
          rel="noopener noreferrer"
          download="${workEscape(item.name || "")}"
        >
          ${workEscape(item.name || "Tải tệp")}
        </a>
      </p>
    `);
  });

  // Hiển thị các liên kết ngoài.
  (day.links || []).forEach(item => {
    items.push(`
      <p>
        🔗
        <a
          href="${workEscape(item.url)}"
          target="_blank"
          rel="noopener noreferrer"
        >
          ${workEscape(item.title || item.url)}
        </a>
      </p>
    `);
  });

  return items.length
    ? `<div class="work-saved-attachments">${items.join("")}</div>`
    : "";
}



function workRestoreDayAttachments(day, data = {}) {
  const groups = [
    {
      type: "image",
      items: data.images || [],
      selector: "[data-image-preview]",
      accept: "image/*"
    },
    {
      type: "video",
      items: data.videos || [],
      selector: "[data-video-preview]",
      accept: "video/*"
    },
    {
      type: "file",
      items: data.files || [],
      selector: "[data-file-preview]",
      accept: "*/*"
    }
  ];

  groups.forEach(group => {
    const preview = day.querySelector(group.selector);
    if (!preview) return;

    group.items.forEach(saved => {
if (
  group.type !== "file" &&
  !(saved.displayUrl || (!saved.encrypted && saved.url))
) {
  return;
}

      const item = document.createElement("div");
      item._workSavedAttachment = { ...saved };
      item.dataset.savedAttachment = "true";
      item.dataset.tempType = group.type;

      const replaceControl = `
        <button type="button" data-open-replace>Thay thế</button>
        <input type="file"
          data-replace-attachment
          data-replace-type="${group.type}"
          accept="${group.accept}"
          hidden>
      `;

      if (group.type === "image") {
        item.className = "work-preview-item";
        item.innerHTML = `
<img src="${workEscape(saved.displayUrl || saved.url)}"
            alt="${workEscape(saved.name || "")}">
          ${replaceControl}
          <button type="button" class="work-preview-remove"
            aria-label="Xóa">×</button>
        `;
      }

      if (group.type === "video") {
        item.className = "work-preview-item";
        item.innerHTML = `
<video src="${workEscape(saved.displayUrl || saved.url)}" controls></video>
          ${replaceControl}
          <button type="button" class="work-preview-remove"
            aria-label="Xóa">×</button>
        `;
      }

      if (group.type === "file") {
        item.className = "work-file-item";
        item.innerHTML = `
          <span>📎</span>
          <span>
            <strong>${workEscape(saved.name || "Tệp đính kèm")}</strong>
            <small>${saved.size
              ? (saved.size / 1024 / 1024).toFixed(2) + " MB"
              : ""}</small>
          </span>
          ${replaceControl}
          <button type="button" aria-label="Xóa tệp">×</button>
        `;
      }

      preview.appendChild(item);
    });
  });
}


function workRenderAll() {
  if (!isVaultUnlocked()) {
    workVaultLocked = true;
    workTasks = [];
    workTopics = [];
  } else {
    workVaultLocked = false;
  }

  workRenderTopics();
  workRenderStatistics();
  workRenderTasks();
}

function workCollectDay(dayElement) {
  const files = selector => Array.from(
    dayElement.querySelector(selector)?.files || []
  ).map(file => ({
    name: file.name,
    size: file.size,
    type: file.type
  }));

  const links = [];

dayElement.querySelectorAll("[data-link-list]").forEach(list => {
  
list.querySelectorAll(".work-link-item").forEach(item => {
  const title = item.querySelector("[data-link-title]")?.value.trim() || "";
  const url = item.querySelector("[data-link-url]")?.value.trim() || "";

  if (url && /^https?:\/\//i.test(url)) {
    links.push({ title, url });
  } else if (url) {
    throw new Error("WORK_LINK_URL_INVALID");
  }
});


  // Nếu người dùng đang nhập mà chưa bấm nút Thêm,
  // vẫn thu thập được liên kết khi bấm Lưu công việc.
  const fields = list.querySelector(".work-link-fields");

  if (fields) {
    const title = fields.querySelector("[data-link-title]")?.value.trim() || "";
    const url = fields.querySelector("[data-link-url]")?.value.trim() || "";

    if (url && /^https?:\/\//i.test(url)) {
      links.push({ title, url });
    } else if (url) {
      throw new Error("WORK_LINK_URL_INVALID");
    }
  }
});

  return {
    date: dayElement.querySelector("[data-day-date]").value,
    completed: !!dayElement.querySelector("[data-day-completed]")?.checked,
    content: dayElement.querySelector("[data-day-content]").innerHTML,
    images: files("[data-day-images]"),
    videos: files("[data-day-videos]"),
    files: files("[data-day-files]"),
    links
  };
}


async function workCollectDayWithUploads(
  dayElement,
  uploadedDuringSave = [],
  attachmentsToDeleteAfterSave = []
) {
  const dayData = workCollectDay(dayElement);

  const groups = [
    { type: "image", selector: "[data-image-preview]", field: "images" },
    { type: "video", selector: "[data-video-preview]", field: "videos" },
    { type: "file", selector: "[data-file-preview]", field: "files" }
  ];

  for (const group of groups) {
    const preview = dayElement.querySelector(group.selector);
    const attachments = [];

    for (const item of Array.from(preview?.children || [])) {
      const file = item._workFile;

      // Tệp mới hoặc tệp được thay thế.
      if (file) {
        const uploaded = await uploadMedia(file, {
          category: group.type,
          page: "work"
        });

// Ghi nhận ngay để có thể dọn tệp nếu Vault khóa giữa quá trình lưu.
uploadedDuringSave.push({
  category: group.type,
  page: "work",
  publicId: uploaded.publicId,
  secureUrl: uploaded.secureUrl,
  encrypted: uploaded.encrypted === true
});

if (!isVaultUnlocked()) {
  throw new Error("VAULT_LOCKED");
}

        const metadata = Object.fromEntries(
          Object.entries({
            name: file.name,
            size: uploaded.bytes,
            type: file.type,
            url: uploaded.url,
            secureUrl: uploaded.secureUrl,
            publicId: uploaded.publicId,
            resourceType: uploaded.resourceType,
            format: uploaded.format,
            bytes: uploaded.bytes,
            width: uploaded.width,
            height: uploaded.height,
	    encrypted: uploaded.encrypted === true,
	    encryption: uploaded.encryption,
            originalBytes: uploaded.originalBytes,
            compressed: uploaded.compressed,
            reductionPercent: uploaded.reductionPercent
          }).filter(([, value]) =>
            value !== undefined && value !== null
          )
        );

        attachments.push(metadata);

        uploadedDuringSave.push({
          category: group.type,
          page: "work",
          publicId: uploaded.publicId,
          secureUrl: uploaded.secureUrl
        });

        // Nếu đây là tệp thay thế, ghi nhận tệp cũ để xóa sau khi RTDB lưu.
        if (item._workReplacedAttachment) {
          attachmentsToDeleteAfterSave.push({
            category: group.type,
            page: "work",
            publicId: item._workReplacedAttachment.publicId,
            secureUrl: item._workReplacedAttachment.secureUrl ||
              item._workReplacedAttachment.url,
	    encrypted: item._workReplacedAttachment.encrypted === true
          });
        }

        continue;
      }

      // Tệp cũ không thay đổi: giữ nguyên metadata.
      if (item._workSavedAttachment) {
        attachments.push({
          ...item._workSavedAttachment
        });
      }
    }

    dayData[group.field] = attachments;
  }

  return dayData;
}


async function workSaveTask(event) {
  event.preventDefault();
  if (!workRequireUnlocked()) return;
  const user = auth.currentUser;

  if (!user || user.uid !== workCurrentUid) {
    workShowMessage("Vui lòng đăng nhập và kiểm tra quyền Work.");
    return;
  }

  const title = document.querySelector("#work-task-title").value.trim();
  const topicId = document.querySelector("#work-task-topic").value;
  const status = document.querySelector("#work-task-status").value;

  if (!title) {
    workShowMessage("Vui lòng nhập tên công việc.");
    return;
  }

  const wasEditing = !!workEditingId;

  const existingTask = wasEditing
    ? workTasks.find(task => task.id === workEditingId)
    : null;

  const taskId = workEditingId || workMakeId();
  const now = Date.now();

  // Danh sách tệp mới đã upload, dùng để dọn nếu lưu RTDB thất bại.
  const uploadedDuringSave = [];
  const attachmentsToDeleteAfterSave = [
  ...workAttachmentsToDelete
  ];
workSetOperationStatus("Đang chuẩn bị lưu...", true);

  try {
    // Upload và thu thập dữ liệu từng ngày.
    const dayElements = Array.from(
      document.querySelectorAll(".work-day-editor")
    );

    const days = [];

    for (const dayElement of dayElements) {
      const dayData = await workCollectDayWithUploads(
  dayElement,
  uploadedDuringSave,
  attachmentsToDeleteAfterSave
  );

      days.push(dayData);
    }

    const completedDays = days.filter(
      day => day.completed
    ).length;

    const savedStatus =
      days.length > 0 && completedDays === days.length
        ? "completed"
        : completedDays > 0
          ? "progress"
          : status;

    const taskData = {
      ...(existingTask || {}),
      id: taskId,
      title,
      topicId,
      status: savedStatus,
      days,
      createdAt: existingTask?.createdAt || now,
      updatedAt: now
    };

    // Chỉ tiếp tục khi Vault vẫn đang mở.
if (!workRequireUnlocked()) {
  throw new Error("VAULT_LOCKED");
}

// Mã hóa toàn bộ nội dung công việc.
const content = await workEncryptRecord(
  {
    title: taskData.title,
    topicId: taskData.topicId,
    status: taskData.status,
    days: taskData.days
  },
  user.uid,
  taskId,
  "task"
);

if (!workRequireUnlocked()) {
  throw new Error("VAULT_LOCKED");
}

const taskRef = ref(
  rtdb,
  `work/${user.uid}/tasks/${taskId}`
);

// RTDB chỉ nhận ID, thời gian và envelope mã hóa.
workSetOperationStatus("Đang lưu dữ liệu đã mã hóa...", true);

await set(taskRef, {
  id: taskId,
  createdAt: taskData.createdAt,
  updatedAt: taskData.updatedAt,
  content
});

recordVaultActivity();

// RTDB đã lưu thành công, bây giờ mới xóa tệp cũ.

if (attachmentsToDeleteAfterSave.length > 0) {
  workSetOperationStatus("Đang xóa tệp cũ trên cloud...", true);
}
for (const media of attachmentsToDeleteAfterSave) {
  if (!media.publicId) continue;

  try {
    await deleteMedia(media);
  } catch (deleteError) {
    console.error(
      "[Smartbook Work] Không thể xóa tệp cũ:",
      media.publicId,
      deleteError
    );
  }
}

workAttachmentsToDelete = [];

    // Listener RTDB tự cập nhật danh sách.
    workCloseModal();
workSetOperationStatus("Đã lưu an toàn.", false);
    workShowMessage(
      wasEditing
        ? "Đã cập nhật công việc và tệp đính kèm vào Smartbook."
        : "Đã lưu công việc và tệp đính kèm vào Smartbook."
    );

  } catch (error) {
    console.error(
      "[Smartbook Work] Lỗi lưu công việc:",
      error
    );



    // Dọn các tệp mới đã upload nếu quá trình lưu thất bại.
    for (const media of uploadedDuringSave) {
      try {
        await deleteMedia(media);
      } catch (deleteError) {
        console.error(
          "[Smartbook Work] Không thể dọn tệp upload lỗi:",
          media.publicId,
          deleteError
        );
      }
    }

    workShowMessage(
      "Không thể lưu công việc hoặc tệp đính kèm. Vui lòng thử lại."
    );
}finally {
  workSetOperationStatus("", false);

  }
}



function workRenderLink(day, title, url) {
  const list = day.querySelector("[data-link-list]");
  const item = document.createElement("div");

  item.className = "work-link-item";

  item.innerHTML = `
    <span>🔗</span>
    <input type="text"
      placeholder="Tên liên kết"
      data-link-title
      value="${workEscape(title || "")}">
    <input type="url"
      placeholder="https://..."
      data-link-url
      value="${workEscape(url || "")}">
    <button type="button" data-remove-link
      aria-label="Xóa liên kết">×</button>
  `;

  list.appendChild(item);
}


function workAddLink(day) {
  const list = day.querySelector("[data-link-list]");
  if (day.querySelector(".work-link-fields")) return;

  const fields = document.createElement("div");
  fields.className = "work-link-fields";
  fields.innerHTML = `
    <input type="text" placeholder="Tên liên kết" data-link-title>
    <input type="url" placeholder="https://..." data-link-url>
    <button type="button" data-save-link>Thêm</button>
  `;
  list.appendChild(fields);
  fields.querySelector("[data-link-title]").focus();
}

function workHandleFileInput(input) {
  const day = input.closest(".work-day-editor");
  if (!day) return;

  const type = input.dataset.dayImages !== undefined ? "image"
    : input.dataset.dayVideos !== undefined ? "video" : "file";

  const previewSelector = type === "image" ? "[data-image-preview]"
    : type === "video" ? "[data-video-preview]" : "[data-file-preview]";

  const preview = day.querySelector(previewSelector);
  if (!preview) return;

  Array.from(input.files || []).forEach(file => {
    const item = document.createElement("div");

    // Giữ đối tượng File thật để bước lưu có thể tải lên Cloudinary.
    item._workFile = file;
    item.dataset.tempFile = file.name;
    item.dataset.tempType = type;

    if (type === "file") {
      item.className = "work-file-item";
      item.innerHTML = `
        <span>📎</span>
        <span>
          <strong>${workEscape(file.name)}</strong>
          <small>${(file.size / 1024 / 1024).toFixed(2)} MB</small>
        </span>
        <button type="button" aria-label="Xóa tệp">×</button>
      `;
    } else {
      const url = URL.createObjectURL(file);
      workObjectUrls.push(url);

      item.className = "work-preview-item";
      item.innerHTML = `
        ${type === "image"
          ? `<img src="${url}" alt="${workEscape(file.name)}">`
          : `<video src="${url}" controls></video>`}
        <button type="button" class="work-preview-remove" aria-label="Xóa">×</button>
      `;
    }

    preview.appendChild(item);
  });

  // Có thể chọn lại cùng một tệp ở lần tiếp theo.
  input.value = "";
}


function workHandleReplaceAttachment(input) {
  const item = input.closest(
    ".work-preview-item, .work-file-item"
  );

  if (!item) return;

  const file = input.files?.[0];
  if (!file) return;

  const type = input.dataset.replaceType;

  // Giữ thông tin tệp cũ để bước lưu có thể xử lý thay thế.
  item._workReplacedAttachment =
    item._workSavedAttachment || item._workReplacedAttachment;

  // Tệp mới chờ upload khi bấm Lưu công việc.
  item._workFile = file;
  item.dataset.tempType = type;
  delete item._workSavedAttachment;

  if (type === "file") {
    const name = item.querySelector("strong");
    const size = item.querySelector("small");

    if (name) name.textContent = file.name;
    if (size) {
      size.textContent =
        (file.size / 1024 / 1024).toFixed(2) + " MB";
    }
  } else {
    const url = URL.createObjectURL(file);
    workObjectUrls.push(url);

    if (type === "image") {
      const image = item.querySelector("img");
      if (image) {
        image.src = url;
        image.alt = file.name;
      }
    } else {
      const video = item.querySelector("video");
      if (video) video.src = url;
    }
  }

  // Cho phép chọn lại chính tệp vừa chọn.
  input.value = "";
}



async function workDeleteTask(taskId) {
  if (!workRequireUnlocked()) return;
  const user = auth.currentUser;

  if (!user || user.uid !== workCurrentUid) {
    workShowMessage("Vui lòng đăng nhập và kiểm tra quyền Work.");
    return;
  }

  const task = workTasks.find(item => item.id === taskId);
  if (!task) return;

  if (!confirm(`Bạn muốn xóa công việc "${task.title}"?`)) {
    return;
  }

if (!workRequireUnlocked()) return;

  // Thu thập toàn bộ media của các ngày trong công việc.
  const mediaMap = new Map();

  const mediaGroups = [
    { field: "images", category: "image" },
    { field: "videos", category: "video" },
    { field: "files", category: "file" }
  ];

  (task.days || []).forEach(day => {
    mediaGroups.forEach(group => {
      (day[group.field] || []).forEach(item => {
        if (!item.publicId) {
          console.warn(
            "[Smartbook Work] Media thiếu publicId:",
            item
          );
          return;
        }

        const key = `${group.category}:${item.publicId}`;

        if (!mediaMap.has(key)) {
          mediaMap.set(key, {
            category: group.category,
            page: "work",
            publicId: item.publicId,
            secureUrl: item.secureUrl || item.url,
	    encrypted: item.encrypted === true
          });
        }
      });
    });
  });

  try {
    const taskRef = ref(
      rtdb,
      `work/${user.uid}/tasks/${taskId}`
    );

    // Bước 1: Xóa công việc trên RTDB.

    if (!workRequireUnlocked()) return;
    await remove(taskRef);

    // Bước 2: Xóa media trên Cloudinary.
    let deletedCount = 0;
    const failedMedia = [];

    for (const media of mediaMap.values()) {
      try {
        await deleteMedia(media);
        deletedCount++;
      } catch (deleteError) {
        failedMedia.push(media);
        console.error(
          "[Smartbook Work] Không thể xóa media trên Cloudinary:",
          media.publicId,
          deleteError
        );
      }
    }

    // Listener RTDB tự cập nhật danh sách.
    if (failedMedia.length > 0) {
      workShowMessage(
        `Đã xóa công việc và ${deletedCount} tệp. ` +
        `Còn ${failedMedia.length} tệp chưa xóa được trên Cloudinary.`
      );
    } else {
      workShowMessage(
        `Đã xóa công việc và ${deletedCount} tệp đính kèm khỏi Smartbook.`
      );
     if (isVaultUnlocked()) recordVaultActivity();
    }

  } catch (error) {
    console.error(
      "[Smartbook Work] Lỗi xóa công việc:",
      error
    );

    workShowMessage(
      "Không thể xóa công việc. Vui lòng thử lại."
    );
  }
}

// Kiểm tra snapshot RTDB có phải chỉ là phản hồi
// của thao tác lưu trạng thái ngày trên thiết bị hiện tại hay không.
function workIsLocalWriteEcho(data) {
  if (!workLocalWriteEchoes.size) return false;

  const rawTasks = workRtdbToArray(data.tasks);
  const rawTopics = workRtdbToArray(data.topics);

  // Tìm các bản ghi khớp với nội dung vừa ghi lên RTDB.
  const matchedEchoes = [];

  for (const [key, marker] of workLocalWriteEchoes) {
    const matched = rawTasks.some(raw =>
      raw.id === marker.taskId &&
      raw.updatedAt === marker.updatedAt &&
      raw.content?.ciphertext === marker.ciphertext
    );

    if (matched) {
      matchedEchoes.push(key);
    }
  }

  if (!matchedEchoes.length) return false;

  // Xóa dấu nhận diện đã khớp, kể cả khi snapshot
  // đồng thời chứa thay đổi khác cần đồng bộ.
  matchedEchoes.forEach(key => {
    workLocalWriteEchoes.delete(key);
  });

  // Kiểm tra các công việc khác không có thay đổi từ xa.
  const tasksUnchanged =
    rawTasks.length === workTasks.length &&
    rawTasks.every(raw => {
      const current = workTasks.find(
        task => task.id === raw.id
      );

      return current &&
        Number(raw.updatedAt || 0) ===
        Number(current.updatedAt || 0);
    });

  // Kiểm tra danh mục cũng không có thay đổi từ xa.
  const topicsUnchanged =
    rawTopics.length === workTopics.length &&
    rawTopics.every(raw => {
      const current = workTopics.find(
        topic => topic.id === raw.id
      );

      return current &&
        Number(raw.createdAt || 0) ===
        Number(current.createdAt || 0);
    });

  return tasksUnchanged && topicsUnchanged;
}

// Lưu lại toàn bộ công việc sau khi thay đổi trạng thái ngày.
// Hàng đợi riêng giúp các lần tick liên tiếp không ghi đè sai thứ tự.
function workPersistTask(task) {
  if (
    !workRequireUnlocked(false) ||
    !workCurrentUid ||
    !task?.id
  ) {
    return Promise.reject(new Error("VAULT_LOCKED"));
  }

  const uid = workCurrentUid;
  const taskId = task.id;

  // Chụp dữ liệu tại thời điểm người dùng thao tác.
  const snapshot = JSON.parse(JSON.stringify(task));

  const previous =
    workTaskSaveQueues.get(taskId) || Promise.resolve();

  const operation = previous.catch(() => {}).then(async () => {
    if (
      !workRequireUnlocked(false) ||
      workCurrentUid !== uid
    ) {
      throw new Error("VAULT_LOCKED");
    }

    const content = await workEncryptRecord(
      {
        title: snapshot.title,
        topicId: snapshot.topicId,
        status: snapshot.status,
        days: snapshot.days || []
      },
      uid,
      taskId,
      "task"
    );

    if (
      !workRequireUnlocked(false) ||
      workCurrentUid !== uid
    ) {
      throw new Error("VAULT_LOCKED");
    }

        // Đánh dấu bản ghi trước khi ghi để listener
    // nhận diện được snapshot phản hồi của chính thao tác này.
    const updatedAt = snapshot.updatedAt || Date.now();

    const echoKey = `${taskId}:${updatedAt}:${content.ciphertext}`;

    workLocalWriteEchoes.set(echoKey, {
      taskId,
      updatedAt,
      ciphertext: content.ciphertext
    });

    try {
      await set(
        ref(rtdb, `work/${uid}/tasks/${taskId}`),
        {
          id: taskId,
          createdAt: snapshot.createdAt || Date.now(),
          updatedAt,
          content
        }
      );
    } catch (error) {
      workLocalWriteEchoes.delete(echoKey);
      throw error;
    }

    if (isVaultUnlocked()) {
      recordVaultActivity();
    }
  });

  workTaskSaveQueues.set(taskId, operation);

  return operation.finally(() => {
    if (workTaskSaveQueues.get(taskId) === operation) {
      workTaskSaveQueues.delete(taskId);
    }
  });
}

function workBindEvents() {
  workAbortController = new AbortController();
  const signal = workAbortController.signal;
  const page = document.querySelector(".work-page");
  const modal = document.querySelector("#work-modal");

  document.querySelector("#work-create-btn").addEventListener("click", () => workOpenModal(), { signal });
  document.querySelector("#work-main-add-btn").addEventListener("click", () => workOpenModal(), { signal });
  document.querySelector("#work-empty-create-btn")?.addEventListener("click", () => workOpenModal(), { signal });
  document.querySelector("#work-add-topic-btn").addEventListener("click", workAddTopic, { signal });
  document.querySelector("#work-toggle-topics").addEventListener("click", () => {
    document.querySelector(".work-sidebar").classList.toggle("collapsed");
  }, { signal });

  document.querySelector("#work-add-day-btn").addEventListener("click", () => {
  const dayList = document.querySelector("#work-day-list");
  if (!dayList) return;

  // Tạo ngày mới và đưa lên đầu danh sách
  const newDay = workCreateDay();
  dayList.prepend(newDay);

  // Cuộn đến ngày mới để nhập ngay
  newDay.scrollIntoView({
    behavior: "smooth",
    block: "start"
  });

  // Đưa con trỏ vào ô ngày
  newDay.querySelector("[data-day-date]")?.focus();
}, { signal });

  document.querySelector("#work-task-form").addEventListener("submit", workSaveTask, { signal });

  ["work-search-input", "work-status-filter", "work-sort-filter"].forEach(id => {
    document.getElementById(id).addEventListener("input", workRenderTasks, { signal });
    document.getElementById(id).addEventListener("change", workRenderTasks, { signal });
  });

  
page.addEventListener("click", event => {
  if (!workRequireUnlocked(false)) return;

    // Ẩn / hiện danh sách danh mục bằng tam giác.
    const topicArrow = event.target.closest("#work-topic-arrow");

    if (topicArrow) {
      event.stopPropagation();

      const list = document.querySelector("#work-topic-list");
      const children = document.querySelector("#work-topic-children");

      if (list && children) {
        const collapsed = !children.hidden;

        children.hidden = collapsed;
        list.dataset.collapsed = String(collapsed);

        topicArrow.textContent = collapsed ? "▶" : "▼";
      }

      return;
    }

    const emptyCreate = event.target.closest("#work-empty-create-btn");

	if (emptyCreate) {
	  workOpenModal();
	  return;
	}
    const topicButton = event.target.closest("[data-topic]");
    if (topicButton) {
      workActiveTopic = topicButton.dataset.topic;
      workRenderTopics();
      workRenderTasks();
      return;
    }

    const deleteTopic = event.target.closest("[data-delete-topic]");
    if (deleteTopic) {
      workDeleteTopic(deleteTopic.dataset.deleteTopic);
      return;
    }

    const expand = event.target.closest("[data-expand-task]");
    if (expand) {
      expand.closest(".work-task-card").classList.toggle("open");
      return;
    }

    const edit = event.target.closest("[data-edit-task]");
    if (edit) {
      workOpenModal(edit.dataset.editTask);
      return;
    }

    const remove = event.target.closest("[data-delete-task]");
   if (remove) {
  const taskId = remove.dataset.deleteTask;
  workDeleteTask(taskId);
  return;
   }
  }, { signal });

page.addEventListener("change", event => {
  if (!workRequireUnlocked(false)) return;

  // Cập nhật chữ trạng thái trong form thêm/chỉnh sửa ngày.
  const editorCheckbox = event.target.closest("[data-day-completed]");

  if (editorCheckbox) {
    const label = editorCheckbox
      .closest(".work-day-completion-editor")
      ?.querySelector("[data-day-completion-label]");

    if (label) {
      label.textContent = editorCheckbox.checked
        ? "Đã hoàn thành"
        : "Chưa hoàn thành";
    }

    return;
  }

  // Xử lý checkbox hoàn thành ngoài timeline.
  const checkbox = event.target.closest("[data-complete-day]");
  if (!checkbox) return;

  const taskId = checkbox.dataset.taskId;
  const dayIndex = Number(checkbox.dataset.dayIndex);

  const task = workTasks.find(item => item.id === taskId);
  if (!task || !task.days?.[dayIndex]) return;

  // Cập nhật dữ liệu ngày
  task.days[dayIndex].completed = checkbox.checked;

  // Cập nhật giao diện ngay tại chỗ, không render lại timeline
  const dayElement = checkbox.closest(".work-task-day");
  if (dayElement) {
  dayElement.classList.toggle("completed", checkbox.checked);

  const label = dayElement.querySelector(
    ".work-day-completion-label"
  );

  if (label) {
    label.textContent = checkbox.checked
      ? "Đã hoàn thành"
      : "Chưa hoàn thành";
  }
}

  // Cập nhật trạng thái tổng thể của công việc
  const completedDays = task.days.filter(day => day.completed === true).length;

  if (completedDays === task.days.length) {
    task.status = "completed";
  } else if (completedDays > 0) {
    task.status = "progress";
  } else {
    task.status = "pending";
  }

  task.updatedAt = Date.now();
// Lưu trạng thái ngày bằng dữ liệu đã mã hóa.
workPersistTask(task).catch(error => {
  console.error(
    "[Smartbook Work] Không thể lưu trạng thái ngày:",
    error
  );

  workShowMessage(
    "Không thể lưu trạng thái ngày. Vui lòng thử lại."
  );
});

  // Chỉ cập nhật thống kê, tuyệt đối không gọi workRenderAll()
  workRenderStatistics();
}, { signal });

  modal.addEventListener("click", event => {
  if (!workRequireUnlocked(false)) return;
    if (event.target.closest("[data-work-close]")) {
      workCloseModal();
      return;
    }

    const removeDay = event.target.closest("[data-remove-day]");
  if (removeDay) {
  removeDay.closest(".work-day-editor")?.remove();
  return;
  }

    const command = event.target.closest("[data-command]");
    if (command) {
      const editor = command.closest(".work-day-editor").querySelector("[data-day-content]");
      editor.focus();
      document.execCommand(command.dataset.command, false, command.dataset.value || null);
      return;
    }

    const addLink = event.target.closest("[data-add-link]");
    if (addLink) {
      workAddLink(addLink.closest(".work-day-editor"));
      return;
    }

    const saveLink = event.target.closest("[data-save-link]");
    if (saveLink) {
      const fields = saveLink.closest(".work-link-fields");
      const title = fields.querySelector("[data-link-title]").value.trim();
      const url = fields.querySelector("[data-link-url]").value.trim();

      if (!url || !/^https?:\/\//i.test(url)) {
        workShowMessage("Vui lòng nhập đường dẫn bắt đầu bằng http:// hoặc https://");
        return;
      }

      workRenderLink(fields.closest(".work-day-editor"), title, url);
      fields.remove();
      return;
    }

    const removeLink = event.target.closest("[data-remove-link]");
    if (removeLink) {
      removeLink.closest(".work-link-item").remove();
      return;
    }

    
const removePreview = event.target.closest(
  ".work-preview-remove, .work-file-item button"
);

if (removePreview) {
  const item = removePreview.closest(
    ".work-preview-item, .work-file-item"
  );

  const oldAttachment =
    item?._workSavedAttachment ||
    item?._workReplacedAttachment;

  if (oldAttachment?.publicId) {
    workAttachmentsToDelete.push({
      category: item.dataset.tempType,
      page: "work",
      publicId: oldAttachment.publicId,
      secureUrl: oldAttachment.secureUrl || oldAttachment.url,
      encrypted: oldAttachment.encrypted === true
    });
  }

  item?.remove();
  return;
}

const openReplace = event.target.closest("[data-open-replace]");
if (openReplace) {
  openReplace
    .closest(".work-preview-item, .work-file-item")
    ?.querySelector("[data-replace-attachment]")
    ?.click();
  return;
}
  }, { signal });

  
modal.addEventListener("change", event => {
  if (!workRequireUnlocked(false)) return;
  if (event.target.matches(
    "[data-day-images], [data-day-videos], [data-day-files]"
  )) {
    workHandleFileInput(event.target);
    return;
  }

  if (event.target.matches("[data-replace-attachment]")) {
    workHandleReplaceAttachment(event.target);
  }
}, { signal });


  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && modal.classList.contains("show")) workCloseModal();
  }, { signal });
}

// =========================================================
// WORK - QUẢN LÝ KẾT NỐI REALTIME DATABASE VÀ E2EE
// =========================================================

// Chỉ dừng listener dữ liệu Work.
function workStopDataListener() {
  workDataUnsubscribe?.();
  workDataUnsubscribe = null;
}

// Dừng toàn bộ listener của tài khoản.
function workStopUserListeners() {
  workAccessUnsubscribe?.();
  workAccessUnsubscribe = null;

  workStopDataListener();
}

// Chuyển dữ liệu RTDB thành mảng.
function workRtdbToArray(value) {
  if (!value) return [];

  if (Array.isArray(value)) {
    return value.filter(Boolean);
  }

  return Object.entries(value).map(([id, item]) => ({
    ...item,
    id: item?.id || id
  }));
}

// Đọc và giải mã một snapshot Work.
async function workLoadSnapshot(data, uid) {
  if (
    !workRequireUnlocked(false) ||
    uid !== workCurrentUid ||
    !workAccessGranted
  ) {
    return false;
  }

  const generation = ++workRealtimeGeneration;

  workRevokeMediaObjectUrls();

  const rawTopics = workRtdbToArray(data.topics);
  const rawTasks = workRtdbToArray(data.tasks);

  const topics = [];
  const tasks = [];

  const legacyTopics = [];
  const legacyTasks = [];

  try {
    // ---------------------------------------------
    // GIẢI MÃ DANH MỤC
    // ---------------------------------------------

    for (const raw of rawTopics) {
      if (raw.content?.encrypted === true) {
        const privateData = await workDecryptRecord(
          raw.content,
          uid,
          raw.id,
          "topic"
        );

        topics.push({
          id: raw.id,
          createdAt: raw.createdAt || 0,
          ...privateData
        });

      } else {
        // Dữ liệu phiên bản cũ: đọc được nhưng chưa mã hóa.
        topics.push({
          id: raw.id,
          name: raw.name || "",
          createdAt: raw.createdAt || 0
        });

        legacyTopics.push(raw);
      }

      if (
        generation !== workRealtimeGeneration ||
        !isVaultUnlocked()
      ) {
        return false;
      }
    }

    // ---------------------------------------------
    // GIẢI MÃ CÔNG VIỆC
    // ---------------------------------------------

    for (const raw of rawTasks) {
      let task;

      if (raw.content?.encrypted === true) {
        const privateData = await workDecryptRecord(
          raw.content,
          uid,
          raw.id,
          "task"
        );

        task = {
          id: raw.id,
          createdAt: raw.createdAt || 0,
          updatedAt: raw.updatedAt || raw.createdAt || 0,
          ...privateData,
          days: workRtdbToArray(privateData.days)
        };

      } else {
        // Dữ liệu cũ chưa mã hóa.
        task = {
          ...raw,
          days: workRtdbToArray(raw.days)
        };

        legacyTasks.push(raw);
      }

      tasks.push(task);

      if (
        generation !== workRealtimeGeneration ||
        !isVaultUnlocked()
      ) {
        return false;
      }
    }

    // ---------------------------------------------
    // GIẢI MÃ MEDIA
    // ---------------------------------------------

    workTopics = topics;
    workTasks = tasks;

    await Promise.all(
      workTasks.map(task =>
        workPrepareTaskMedia(task, generation)
      )
    );

    if (generation !== workRealtimeGeneration) {
      return false;
    }

    if (!isVaultUnlocked() || uid !== workCurrentUid) {
      workRevokeMediaObjectUrls();
      return false;
    }

    workVaultLocked = false;
    workRenderAll();

    // ---------------------------------------------
    // TỰ ĐỘNG MÃ HÓA DỮ LIỆU WORK CŨ
    // ---------------------------------------------

    // Gộp nhiều bản ghi vào một lần update để tránh tạo
    // nhiều snapshot trung gian không cần thiết.
    const migrationPatch = {};

    for (const oldTopic of legacyTopics) {
      if (!oldTopic?.id) continue;

      const content = await workEncryptRecord(
        {
          name: oldTopic.name || ""
        },
        uid,
        oldTopic.id,
        "topic"
      );

      if (
        generation !== workRealtimeGeneration ||
        !isVaultUnlocked()
      ) {
        return true;
      }

      migrationPatch[`topics/${oldTopic.id}`] = {
        id: oldTopic.id,
        createdAt: oldTopic.createdAt || Date.now(),
        content
      };
    }

    for (const oldTask of legacyTasks) {
      if (!oldTask?.id) continue;

      const content = await workEncryptRecord(
        {
          title: oldTask.title || "",
          topicId: oldTask.topicId || "",
          status: oldTask.status || "pending",
          days: workRtdbToArray(oldTask.days)
        },
        uid,
        oldTask.id,
        "task"
      );

      if (
        generation !== workRealtimeGeneration ||
        !isVaultUnlocked()
      ) {
        return true;
      }

      migrationPatch[`tasks/${oldTask.id}`] = {
        id: oldTask.id,
        createdAt: oldTask.createdAt || Date.now(),
        updatedAt:
          oldTask.updatedAt ||
          oldTask.createdAt ||
          Date.now(),
        content
      };
    }

    // Chỉ ghi đè dữ liệu cũ sau khi mã hóa thành công.
    if (
      Object.keys(migrationPatch).length > 0 &&
      generation === workRealtimeGeneration &&
      isVaultUnlocked()
    ) {
      await update(
        ref(rtdb, `work/${uid}`),
        migrationPatch
      );

      if (isVaultUnlocked()) {
        recordVaultActivity();
      }
    }
    
    return true;

  } catch (error) {
    if (generation !== workRealtimeGeneration) {
      return false;
    }

    if (!isVaultUnlocked()) {
      workRevokeMediaObjectUrls();
      return false;
    }

    console.error(
      "[Smartbook Work] Lỗi giải mã dữ liệu:",
      error
    );

    workTasks = [];
    workTopics = [];

    workRevokeMediaObjectUrls();
    workRenderAll();

    const timeline = document.querySelector("#work-timeline");

    if (timeline) {
      timeline.innerHTML = `
        <div class="work-empty-state">
          <h3>Không thể mở dữ liệu công việc</h3>
          <p>
            Kiểm tra Vault và Recovery Key;
            dữ liệu trên máy chủ vẫn được giữ nguyên.
          </p>
        </div>
      `;
    }

    return false;
  }
}

// Bắt đầu listener xác thực và quyền truy cập Work.
function workStartRealtime() {
  workAuthUnsubscribe?.();

  workAuthUnsubscribe = onAuthStateChanged(
    auth,
    user => {
      workStopUserListeners();

      workRealtimeGeneration++;
      workRevokeMediaObjectUrls();

      workCurrentUid = user?.uid || null;
      workAccessGranted = false;

      workTasks = [];
      workTopics = [];

      if (!user) {
        workRenderAll();
        return;
      }

      // Kiểm tra trạng thái và quyền Work.
      const accessRef = ref(
        rtdb,
        `access/${user.uid}`
      );

      workAccessUnsubscribe = onValue(
        accessRef,
        snapshot => {
          if (workCurrentUid !== user.uid) return;

          const access = snapshot.val();

          const canUseWork =
            access?.status === "approved" &&
            access?.permissions?.work === true;

          workAccessGranted = canUseWork;

          if (!canUseWork) {
            workRealtimeGeneration++;

            // Chỉ dừng listener dữ liệu, vẫn giữ listener quyền
            // để nhận biết khi Admin cấp quyền lại.
            workStopDataListener();

            workRevokeMediaObjectUrls();

            workTasks = [];
            workTopics = [];

            workRenderAll();

            console.warn(
              "[Smartbook Work] Tài khoản chưa được cấp quyền Work."
            );

            return;
          }

          // Không tạo trùng listener dữ liệu.
          if (workDataUnsubscribe) return;

          const workRef = ref(
            rtdb,
            `work/${user.uid}`
          );

          workDataUnsubscribe = onValue(
            workRef,
            snapshot => {
              if (
                workCurrentUid !== user.uid ||
                !workAccessGranted
              ) {
                return;
              }

		// Bỏ qua snapshot chỉ phản hồi thao tác lưu
              // trạng thái ngày vừa thực hiện trên thiết bị này.
              const latestData = snapshot.val() || {};

              if (workIsLocalWriteEcho(latestData)) {
                return;
              }

              // Nếu Vault khóa thì không giải mã hoặc hiển thị.
              if (!workRequireUnlocked(false)) {
                workRealtimeGeneration++;

                workTasks = [];
                workTopics = [];

                workRevokeMediaObjectUrls();
                workRenderAll();

                const timeline = document.querySelector(
                  "#work-timeline"
                );

                if (timeline) {
                  timeline.innerHTML = `
                    <div class="work-empty-state">
                      <h3>Két bảo mật đang khóa</h3>
                      <p>Mở két để xem dữ liệu công việc.</p>
                    </div>
                  `;
                }

                return;
              }

              workLoadSnapshot(
                snapshot.val() || {},
                user.uid
              );
            },
            error => {
              console.error(
                "[Smartbook Work] Lỗi đọc dữ liệu:",
                error
              );
            }
          );
        },
        error => {
          console.error(
            "[Smartbook Work] Lỗi kiểm tra quyền:",
            error
          );
        }
      );
    }
  );
}

// =========================================================
// WORK - KHỞI TẠO TRANG
// =========================================================

export function initPage() {
  workTasks = [];
  workTopics = [];
  workActiveTopic = "all";
  workEditingId = null;

  workAccessGranted = false;
  workTaskSaveQueues.clear();

  const modal = document.querySelector("#work-modal");

  if (modal && modal.parentElement !== document.body) {
    document.body.appendChild(modal);
  }

  workBindEvents();

  // SPA không nhất thiết reload trang khi Vault mở.
  // Lần tương tác kế tiếp sẽ đọc lại dữ liệu Work.
  const refreshAfterUnlock = async () => {
    if (!workVaultLocked || !isVaultUnlocked()) {
      return;
    }

    if (!workCurrentUid || !workAccessGranted) {
      return;
    }

    const uid = workCurrentUid;

    // Đánh dấu đang nạp để tránh nhiều lần pointerdown
    // tạo ra nhiều yêu cầu đọc đồng thời.
    workVaultLocked = false;

    try {
      const snapshot = await get(
        ref(rtdb, `work/${uid}`)
      );

      if (
        uid !== workCurrentUid ||
        !workAccessGranted ||
        !isVaultUnlocked()
      ) {
        return;
      }

      await workLoadSnapshot(
        snapshot.val() || {},
        uid
      );

    } catch (error) {
      workVaultLocked = true;

      console.error(
        "[Smartbook Work] Không thể nạp lại sau khi mở Vault:",
        error
      );
    }
  };

  workRefreshAfterUnlockHandler = refreshAfterUnlock;

  document.addEventListener(
    "pointerdown",
    workRefreshAfterUnlockHandler
  );

  // Đăng ký nhận sự kiện Vault khóa.
  workVaultUnsubscribe?.();

  workVaultUnsubscribe = onVaultLocked(
    workHandleVaultLocked
  );

  workVaultLocked = !isVaultUnlocked();

  workRenderAll();

  if (workVaultLocked) {
    const timeline = document.querySelector(
      "#work-timeline"
    );

    if (timeline) {
      timeline.innerHTML = `
        <div class="work-empty-state">
          <h3>Két bảo mật đang khóa</h3>
          <p>Mở két để xem dữ liệu công việc.</p>
        </div>
      `;
    }
  }

  workStartRealtime();
}

// =========================================================
// WORK - HỦY KẾT NỐI KHI RỜI TRANG
// =========================================================

export function destroyPage() {
  if (workRefreshAfterUnlockHandler) {
    document.removeEventListener(
      "pointerdown",
      workRefreshAfterUnlockHandler
    );

    workRefreshAfterUnlockHandler = null;
  }

  workVaultUnsubscribe?.();
  workVaultUnsubscribe = null;

  workAuthUnsubscribe?.();
  workAuthUnsubscribe = null;

  workStopUserListeners();

  workCurrentUid = null;
  workAccessGranted = false;

  workRealtimeGeneration++;

  workAbortController?.abort();
  workAbortController = null;

  workCloseModal();

  workRevokeObjectUrls();
  workRevokeMediaObjectUrls();

  workTasks = [];
  workTopics = [];

  workActiveTopic = "all";
  workEditingId = null;

  workTaskSaveQueues.clear();
}
