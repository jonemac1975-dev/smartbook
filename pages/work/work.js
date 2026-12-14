import { auth, rtdb } from "../../js/firebase-config.js";
import { ref, onValue, set, get, update, remove} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-database.js";
import { onAuthStateChanged} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-auth.js";
import { uploadMedia, downloadMedia, deleteMedia} from "../../js/media-api.js";
import { getVaultKey, recordVaultActivity, isVaultUnlocked, onVaultLocked} from "../../scripts/vault-session.js";

let workTasks = [];
let workTopics = [];
let workActiveTopic = "all";
let workActiveProjectId = "all";
let workActiveSubtaskId = "";
let workPreviewProjectIds = new Set();
let workPreviewSubtaskIds = new Set();
let workEditingLevel = "project";
let workEditingParentId = "";
let workEditingSubtaskId = "";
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
// Trạng thái sẵn sàng của Work Adapter
let workAIDataLoadedUid = null;
let workAIAdapterRef = null;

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
      "Đang khóa Vault. Vui lòng mở để tiếp tục."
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

  const allDays = [
    ...(task.days || []),
    ...(task.subtasks || []).flatMap(subtask => subtask.days || [])
  ];

  for (const day of allDays) {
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
  workAIDataLoadedUid = null;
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
        <h3>Vault bảo mật đang khóa</h3>
        <p>Mở Vault để xem dữ liệu công việc.</p>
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
  const dataItems = Array.isArray(data.items) ? data.items : [];
  const dayCompleted = dataItems.length
    ? dataItems.every(item => item.completed === true)
    : data.completed === true;

  // Trạng thái ngày phản ánh trạng thái của toàn bộ đầu việc bên trong.
  const completion = document.createElement("label");
  completion.className = "work-day-completion-editor";
  completion.innerHTML = `
    <input
      type="checkbox"
      data-day-completed
      ${dayCompleted ? "checked" : ""}
    >
        <span data-day-completion-label>
      ${dayCompleted ? "Đã hoàn thành" : "Chưa hoàn thành"}
    </span>
  `;

  day.prepend(completion);

  day.querySelector("[data-day-date]").value = data.date || workToday();
  day.querySelector("[data-day-content]").innerHTML = data.content || "";
  day.dataset.progressItems = JSON.stringify(Array.isArray(data.items) ? data.items : []);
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

  workEditingLevel = "project";
  workEditingParentId = "";
  workEditingSubtaskId = "";
  workEditingId = taskId;
  form.reset();
  dayList.innerHTML = "";
  workRevokeObjectUrls();
  workAttachmentsToDelete = [];
  const task = taskId ? workTasks.find(item => item.id === taskId) : null;
  title.textContent = task ? "CHỈNH SỬA DỰ ÁN/ĐỀ TÀI" : "TẠO DỰ ÁN/ĐỀ TÀI";
  const titleLabel = document.querySelector('label[for="work-task-title"]');
  if (titleLabel) titleLabel.innerHTML = 'Tên dự án/đề tài <span>*</span>';
  document.querySelector("#work-task-title").placeholder = "Nhập tên dự án/đề tài...";
  document.querySelector("#work-task-title").value = task?.title || "";
  document.querySelector("#work-task-topic").value = task?.topicId || "";
  document.querySelector("#work-task-status").value = task?.status || "pending";
  const topicGroup = document.querySelector("#work-task-topic")?.closest(".work-form-group");
  if (topicGroup) topicGroup.hidden = false;
  const formRow = modal.querySelector(".work-form-row");
  if (formRow) formRow.hidden = false;
  const progressHeading = modal.querySelector(".work-progress-heading");
  const showLegacyDays = !!(task?.days?.length);
  if (progressHeading) progressHeading.hidden = !showLegacyDays;
  if (task?.days?.length) task.days.forEach(day => dayList.appendChild(workCreateDay(day)));

  modal.classList.add("show");
  modal.setAttribute("aria-hidden", "false");
  document.body.style.overflow = "hidden";
  document.querySelector("#work-task-title").focus();
}

function workOpenSubtaskModal(projectId, subtaskId = null, addDay = false) {
  if (!workRequireUnlocked()) return;
  const project = workTasks.find(item => item.id === projectId);
  if (!project) return workShowMessage("Không tìm thấy dự án/đề tài.");
  const subtask = subtaskId ? (project.subtasks || []).find(item => item.id === subtaskId) : null;
  if (subtaskId && !subtask) return workShowMessage("Không tìm thấy mục công việc.");
  const modal = document.querySelector("#work-modal");
  const form = document.querySelector("#work-task-form");
  const dayList = document.querySelector("#work-day-list");
  if (!modal || !form || !dayList) return;
  workEditingLevel = "subtask";
  workEditingParentId = projectId;
  workEditingSubtaskId = subtaskId || "";
  workEditingId = projectId;
  form.reset();
  dayList.innerHTML = "";
  workRevokeObjectUrls();
  workAttachmentsToDelete = [];
  document.querySelector("#work-modal-title").textContent = subtask ? "CHỈNH SỬA CÔNG VIỆC" : "TẠO MỤC CÔNG VIỆC";
  const titleLabel = document.querySelector('label[for="work-task-title"]');
  if (titleLabel) titleLabel.innerHTML = 'Tên mục công việc <span>*</span>';
  document.querySelector("#work-task-title").placeholder = "Nhập tên mục công việc...";
  document.querySelector("#work-task-title").value = subtask?.title || "";
  document.querySelector("#work-task-status").value = subtask?.status || "pending";
  const formRow = modal.querySelector(".work-form-row");
  if (formRow) formRow.hidden = true;
  const topicGroup = document.querySelector("#work-task-topic")?.closest(".work-form-group");
  if (topicGroup) topicGroup.hidden = true;
  const progressHeading = modal.querySelector(".work-progress-heading");
  if (progressHeading) progressHeading.hidden = false;
  (subtask?.days || []).forEach(day => dayList.appendChild(workCreateDay(day)));
  if (addDay) dayList.prepend(workCreateDay({ date: workToday() }));
  modal.classList.add("show");
  modal.setAttribute("aria-hidden", "false");
  document.body.style.overflow = "hidden";
  if (addDay) {
    dayList.querySelector(".work-day-editor [data-day-date]")?.focus();
  } else if (window.smartbookWorkActiveDate) {
    const selectedEditor = Array.from(dayList.querySelectorAll(".work-day-editor"))
      .find(element => element.querySelector("[data-day-date]")?.value === window.smartbookWorkActiveDate);
    selectedEditor?.querySelector("[data-day-content]")?.focus();
  } else {
    document.querySelector("#work-task-title").focus();
  }
}

async function workSaveSubtask(event) {
  event.preventDefault();
  if (!workRequireUnlocked()) return;
  const user = auth.currentUser;
  if (!user || user.uid !== workCurrentUid) return workShowMessage("Vui lòng đăng nhập và kiểm tra quyền Work.");
  const project = workTasks.find(item => item.id === workEditingParentId);
  if (!project) return workShowMessage("Không tìm thấy dự án/đề tài cần lưu.");
  const title = document.querySelector("#work-task-title").value.trim();
  if (!title) return workShowMessage("Vui lòng nhập tên mục công việc.");
  const parent = JSON.parse(JSON.stringify(project));
  parent.subtasks = Array.isArray(parent.subtasks) ? parent.subtasks : [];
  const existing = workEditingSubtaskId ? parent.subtasks.find(x => x.id === workEditingSubtaskId) : null;
  if (workEditingSubtaskId && !existing) return workShowMessage("Mục công việc không còn tồn tại. Vui lòng tải lại Work.");
  const duplicate = parent.subtasks.find(x => x.id !== workEditingSubtaskId && x.title.trim().toLocaleLowerCase("vi") === title.toLocaleLowerCase("vi"));
  if (duplicate) return workShowMessage("Mục công việc này đã tồn tại trong dự án/đề tài.");
  const uploadedDuringSave = [];
  const attachmentsToDeleteAfterSave = [...workAttachmentsToDelete];
  workSetOperationStatus("Đang chuẩn bị lưu mục công việc...", true);
  try {
    const days = [];
    for (const element of Array.from(document.querySelectorAll("#work-day-list .work-day-editor"))) {
      days.push(await workCollectDayWithUploads(element, uploadedDuringSave, attachmentsToDeleteAfterSave));
    }
    days.sort((a, b) => String(a.date || "").localeCompare(String(b.date || "")));
    const subtask = {
      ...(existing || {}),
      id: existing?.id || workMakeId(),
      title,
      status: "pending",
      days,
      createdAt: existing?.createdAt || Date.now(),
      updatedAt: Date.now()
    };
    const counts = workAIGetTaskProgress({ days });
    subtask.status = counts.total && counts.completed === counts.total ? "completed" : counts.total ? "progress" : "pending";
    if (existing) parent.subtasks = parent.subtasks.map(x => x.id === existing.id ? subtask : x);
    else parent.subtasks.push(subtask);
    workAIRefreshTaskStatus(parent);
    await workAISaveTaskObject(parent, user.uid);
    for (const media of attachmentsToDeleteAfterSave) {
      if (!media.publicId) continue;
      try { await deleteMedia(media); } catch (error) { console.error("[Smartbook Work] Không thể xóa tệp cũ:", media.publicId, error); }
    }
    workAttachmentsToDelete = [];
    workActiveProjectId = parent.id;
    workActiveSubtaskId = subtask.id;
    // Không tự chọn ngày mới nhất sau khi lưu; chỉ giữ ngày đã được người dùng chọn
    // nếu ngày đó vẫn còn trong mục nhỏ.
    window.smartbookWorkActiveDate = days.some(day => day.date === window.smartbookWorkActiveDate)
      ? window.smartbookWorkActiveDate
      : "";
    workCloseModal();
    workShowMessage(existing ? "Đã cập nhật mục công việc và tiến trình." : "Đã tạo mục công việc.");
  } catch (error) {
    console.error("[Smartbook Work] Lỗi lưu mục công việc:", error);
    for (const media of uploadedDuringSave) { try { await deleteMedia(media); } catch {} }
    workShowMessage("Không thể lưu mục nhỏ. Vui lòng thử lại.");
  } finally {
    workSetOperationStatus("", false);
  }
}

async function workDeleteSubtask(projectId, subtaskId) {
  if (!workRequireUnlocked()) return;
  const project = workTasks.find(item => item.id === projectId);
  const subtask = project?.subtasks?.find(item => item.id === subtaskId);
  if (!project || !subtask) return workShowMessage("Không tìm thấy mục công việc.");
  if (!confirm(`Xóa mục công việc “${subtask.title}” trong dự án/đề tài “${project.title}” và toàn bộ ngày/đầu việc bên trong?`)) return;
  const clone = JSON.parse(JSON.stringify(project));
  const removed = clone.subtasks.find(x => x.id === subtaskId);
  clone.subtasks = clone.subtasks.filter(x => x.id !== subtaskId);
  workAIRefreshTaskStatus(clone);
  try {
    await workAISaveTaskObject(clone, auth.currentUser.uid);
    for (const day of removed?.days || []) {
      for (const [field, category] of [["images", "image"], ["videos", "video"], ["files", "file"]]) {
        for (const item of day[field] || []) if (item.publicId) {
          try { await deleteMedia({ category, page: "work", publicId: item.publicId, secureUrl: item.secureUrl || item.url, encrypted: item.encrypted === true }); } catch (error) { console.error("[Smartbook Work] Xóa media mục nhỏ lỗi:", error); }
        }
      }
    }
    if (workActiveSubtaskId === subtaskId) {
      workActiveSubtaskId = "";
      window.smartbookWorkActiveDate = "";
    }
    workShowMessage("Đã xóa công việc và các tiến trình bên trong.");
  } catch (error) {
    console.error("[Smartbook Work] Xóa công việc lỗi:", error);
    workShowMessage("Không thể xóa công việc. Dữ liệu vẫn được giữ nguyên.");
  }
}

async function workDeleteSubtaskDay(projectId, subtaskId, dayIndex) {
  if (!workRequireUnlocked()) return;
  const project = workTasks.find(item => item.id === projectId);
  const subtask = project?.subtasks?.find(item => item.id === subtaskId);
  const day = subtask?.days?.[dayIndex];
  if (!project || !subtask || !day) return;
  if (!confirm(`Xóa ngày ${day.date || "chưa có ngày"} và các đầu việc bên trong mục “${subtask.title}”?`)) return;
  const clone = JSON.parse(JSON.stringify(project));
  const target = clone.subtasks.find(x => x.id === subtaskId);
  const removed = target.days.splice(dayIndex, 1)[0];
  workAIRefreshTaskStatus(clone);
  try {
    await workAISaveTaskObject(clone, auth.currentUser.uid);
    for (const [field, category] of [["images", "image"], ["videos", "video"], ["files", "file"]]) {
      for (const item of removed?.[field] || []) if (item.publicId) {
        try { await deleteMedia({ category, page: "work", publicId: item.publicId, secureUrl: item.secureUrl || item.url, encrypted: item.encrypted === true }); } catch (error) { console.error("[Smartbook Work] Xóa media ngày lỗi:", error); }
      }
    }
    if (window.smartbookWorkActiveDate === removed.date) window.smartbookWorkActiveDate = "";
    workShowMessage(`Đã xóa ngày ${removed.date || "đã chọn"}.`);
  } catch (error) {
    console.error("[Smartbook Work] Xóa ngày lỗi:", error);
    workShowMessage("Không thể xóa ngày. Dữ liệu vẫn được giữ nguyên.");
  }
}

function workCloseModal() {
  const modal = document.querySelector("#work-modal");
  if (!modal) return;

  modal.classList.remove("show");
  modal.setAttribute("aria-hidden", "true");
  document.body.style.overflow = "";
  workRevokeObjectUrls();
  workEditingId = null;
  workEditingLevel = "project";
  workEditingParentId = "";
  workEditingSubtaskId = "";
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

  const name = prompt("Nhập tên dự án/đề tài:");

  if (!name || !name.trim()) return;
  if (!workRequireUnlocked()) return;

  const cleanName = name.trim();

  if (
    workTopics.some(
      topic => topic.name.toLowerCase() === cleanName.toLowerCase()
    )
  ) {
    workShowMessage("dự án/đề tài này đã tồn tại.");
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

    workShowMessage("Đã lưu dự án/đề tài an toàn.");

  } catch (error) {
    console.error(
      "[Smartbook Work] Lỗi thêm dự án/đề tài:",
      error
    );

    workShowMessage(
      "Không thể lưu dự án/đề tài. Kiểm tra trạng thái Vault và thử lại."
    );
  }
}



async function workDeleteTopic(topicId) {
  if (!workRequireUnlocked()) return;
  const user = auth.currentUser;

  if (!user || user.uid !== workCurrentUid) {
    workShowMessage("Vui lòng đăng nhập và kiểm tra quyền Work.");
     return false;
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

    workShowMessage("Đã xóa dự án/đề tài.");

  } catch (error) {
    console.error("[Smartbook Work] Lỗi xóa dự án/đề tài:", error);
    workShowMessage("Không thể xóa dự án/đề tài. Vui lòng thử lại.");
  }
}



function workRenderTopics() {
  const list = document.querySelector("#work-topic-list");
  const select = document.querySelector("#work-task-topic");
  if (!list || !select) return;

  const collapsed = list.dataset.collapsed === "true";
  list.innerHTML = `
    <button type="button" class="work-topic-item ${workActiveProjectId === "all" ? "active" : ""}" data-project-select="all">
      <span class="work-topic-symbol">▦</span><span>Tất cả dự án</span><b>${workTasks.length}</b>
      <span class="work-topic-arrow" id="work-topic-arrow">${collapsed ? "▶" : "▼"}</span>
    </button>
    <div id="work-topic-children" ${collapsed ? "hidden" : ""}>
      ${workTasks.map(project => `
        <section class="work-tree-project ${workActiveProjectId === project.id ? "active" : ""}">
          <div class="work-tree-project-row">
            <button type="button" class="work-tree-select" data-project-select="${workEscape(project.id)}">
              <span>📁</span><span>${workEscape(project.title || "dự án/đề tài chưa có tên")}</span>
              <b>${(project.subtasks || []).length}</b>
            </button>
            <button type="button" class="work-tree-add" data-add-subtask="${workEscape(project.id)}" title="Thêm công việc">＋</button>
          </div>
          ${(project.subtasks || []).map(subtask => {
            const childItems = (subtask.days || []).flatMap(day => workAIEnsureProgressItems(day));
            const childDone = childItems.filter(item => item.completed).length;
            return `<button type="button" class="work-tree-subtask ${workActiveSubtaskId === subtask.id ? "active" : ""}" data-subtask-select="${workEscape(subtask.id)}" data-project-id="${workEscape(project.id)}">
              <span>📂</span><span>${workEscape(subtask.title || "công việc")}</span><small>${childDone}/${childItems.length}</small>
            </button>`;
          }).join("")}
        </section>
      `).join("")}
    </div>
  `;

  select.innerHTML = `
    <option value="">Không phân loại</option>
    ${workTopics.map(topic => `<option value="${workEscape(topic.id)}">${workEscape(topic.name)}</option>`).join("")}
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
    "#work-topic-count": workTasks.reduce((sum, project) => sum + (project.subtasks || []).length, 0),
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
  const search = document.querySelector("#work-search-input")?.value.trim().toLocaleLowerCase("vi") || "";
  const status = document.querySelector("#work-status-filter")?.value || "all";
  const sort = document.querySelector("#work-sort-filter")?.value || "newest";
  let result = workTasks.filter(project => {
    if (workActiveProjectId !== "all" && project.id !== workActiveProjectId) return false;
    if (status !== "all" && project.status !== status) return false;
    if (workActiveSubtaskId && !(project.subtasks || []).some(x => x.id === workActiveSubtaskId)) return false;
    if (!search) return true;
    const text = [project.title, workAITopicName(project), ...(project.subtasks || []).flatMap(subtask => [subtask.title, ...(subtask.days || []).flatMap(day => [day.date, workAIPlainText(day.content || "")])]), ...(project.days || []).flatMap(day => [day.date, workAIPlainText(day.content || "")])].join(" ").toLocaleLowerCase("vi");
    return text.includes(search);
  });
  if (sort === "newest") result.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  if (sort === "oldest") result.sort((a, b) => (a.updatedAt || 0) - (b.updatedAt || 0));
  if (sort === "name") result.sort((a, b) => a.title.localeCompare(b.title, "vi"));
  return result;
}

function workExportProjectPdf(projectId) {
  const project = workTasks.find(item => item.id === projectId);
  if (!project) return workShowMessage("Không tìm thấy dự án/đề tài cần xuất PDF.");
  const printWindow = window.open("", "_blank");
  if (!printWindow) return workShowMessage("Trình duyệt đang chặn cửa sổ xuất PDF. Hãy cho phép pop-up rồi thử lại.");
  const statusLabel = workStatusLabels[project.status] || workStatusLabels.pending;
  const subtasks = Array.isArray(project.subtasks) ? project.subtasks : [];
  const renderDay = (day, index) => {
    const items = workAIEnsureProgressItems(day);
    const date = workEscape(day.date || `Ngày ${index + 1}`);
    const taskList = items.length
      ? `<ul>${items.map(item => `<li class="${item.completed ? "done" : ""}">${workEscape(item.text)}</li>`).join("")}</ul>`
      : `<div class="empty">${workEscape(workAIPlainText(day.content || "Chưa có đầu việc."))}</div>`;
    const attachmentLinks = [
      ...(day.images || []).map(item => ({ label: item.name || "Hình ảnh", url: item.displayUrl || (!item.encrypted ? item.url : "") })),
      ...(day.videos || []).map(item => ({ label: item.name || "Video", url: item.displayUrl || (!item.encrypted ? item.url : "") })),
      ...(day.files || []).map(item => ({ label: item.name || "Tệp đính kèm", url: item.displayUrl || (!item.encrypted ? item.url : "") })),
      ...(day.links || []).map(item => ({ label: item.title || item.url, url: item.url }))
    ].filter(item => item.url);
    return `<section class="day"><h4>${date}</h4>${taskList}${attachmentLinks.length ? `<div class="attachments">${attachmentLinks.map(item => `<div>↗ ${workEscape(item.label)} — ${workEscape(item.url)}</div>`).join("")}</div>` : ""}</section>`;
  };
  const subtaskHtml = subtasks.length ? subtasks.map(subtask => {
    const days = Array.isArray(subtask.days) ? [...subtask.days].sort((a,b) => String(a.date || "").localeCompare(String(b.date || ""))) : [];
    return `<section class="subtask"><h3>${workEscape(subtask.title || "công việc")}</h3>${days.length ? days.map(renderDay).join("") : `<p class="empty">Chưa có ngày làm việc.</p>`}</section>`;
  }).join("") : `<p class="empty">Mục lớn chưa có mục nhỏ.</p>`;
  const legacyDays = Array.isArray(project.days) ? [...project.days].sort((a,b) => String(a.date || "").localeCompare(String(b.date || ""))) : [];
  printWindow.document.open();
  printWindow.document.write(`<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>${workEscape(project.title || "Mục lớn")}</title><style>
    @page{size:A4;margin:18mm}*{box-sizing:border-box}body{font:13px/1.55 Arial,sans-serif;color:#17243a;margin:0}h1{font-size:23px;color:#173a60;margin:0 0 6px}h2{font-size:16px;margin:20px 0 8px;color:#173a60}h3{font-size:15px;margin:0 0 10px;color:#24547c}h4{font-size:13px;margin:0 0 7px;color:#315d80}.meta{color:#66778a;margin-bottom:18px}.subtask{margin:14px 0 18px;padding:12px;border:1px solid #dce5ef;border-radius:8px;break-inside:avoid}.day{margin:9px 0;padding:10px 12px;background:#f7f9fc;border-left:3px solid #ed8a24;break-inside:avoid}ul{margin:6px 0 0;padding-left:22px}li{margin:4px 0}.done{text-decoration:line-through;color:#7b8794}.empty{color:#7b8794;font-style:italic}.attachments{margin-top:8px;font-size:11px;color:#496987;overflow-wrap:anywhere}footer{margin-top:24px;padding-top:8px;border-top:1px solid #dce5ef;color:#8793a2;font-size:10px}@media print{a{color:inherit;text-decoration:none}}
    </style></head><body><h1>${workEscape(project.title || "Dự án/đề tài")}</h1><div class="meta">Trạng thái: ${workEscape(statusLabel)} · ${subtasks.length} Công việc · Xuất ngày ${workEscape(workToday())}</div>${legacyDays.length ? `<h2>Tiến trình cũ chưa phân vào mục nhỏ</h2>${legacyDays.map(renderDay).join("")}` : ""}<h2>Các mục nhỏ</h2>${subtaskHtml}<footer>Smartbook Work · ${workEscape(project.title || "Mục lớn")}</footer><script>window.addEventListener('load',()=>{setTimeout(()=>window.print(),300)});</script></body></html>`);
  printWindow.document.close();
}

function workRenderTasks() {
  const container = document.querySelector("#work-timeline");
  const resultCount = document.querySelector("#work-result-count");
  if (!container || !resultCount) return;
  const projects = workGetFilteredTasks();
  const selectedProject = workTasks.find(x => x.id === workActiveProjectId);
  const selectedSubtask = selectedProject?.subtasks?.find(x => x.id === workActiveSubtaskId);
  resultCount.textContent = workActiveSubtaskId ? "Đầu việc của công việc" : workActiveProjectId !== "all" ? "Các công việc trong dự án/đề tài" : `${projects.length} mục dự án/đề tài`;
  const mainAddButton = document.querySelector("#work-main-add-btn");
  if (mainAddButton) mainAddButton.textContent = workActiveProjectId === "all" ? "＋ Tạo dự án" : workActiveSubtaskId ? (window.smartbookWorkActiveDate ? "＋ Thêm đầu việc" : "＋ Thêm ngày") : "＋ Thêm công việc";

  if (!projects.length) {
    container.innerHTML = `<div class="work-empty-state"><div class="work-empty-icon">▤</div><h3>Chưa có mục phù hợp</h3><p>Tạo dự án/đề tài đầu tiên để bắt đầu quản lý công việc theo 4 cấp.</p><button type="button" class="work-primary-btn" id="work-empty-create-btn">＋ Tạo dự án</button></div>`;
    return;
  }

  const renderDay = (project, day, dayIndex, subtask = null) => {
    const items = workAIEnsureProgressItems(day);
    const completed = items.length ? items.every(item => item.completed) : day.completed === true;
    const subtaskAttr = subtask ? `data-subtask-id="${workEscape(subtask.id)}"` : "";
    return `
      <article class="work-task-day ${completed ? "completed" : ""}">
        <div class="work-tree-day-heading">
          <label class="work-day-completion">
            <input type="checkbox" data-complete-day data-task-id="${workEscape(project.id)}" ${subtaskAttr} data-day-index="${dayIndex}" ${completed ? "checked" : ""}>
            <span class="work-day-completion-date">${workEscape(day.date || "Chưa có ngày")}</span>
            <span class="work-day-completion-label">${completed ? "Đã hoàn thành" : "Chưa hoàn thành"}</span>
          </label>
          ${subtask ? `<div class="work-tree-day-actions"><button type="button" class="work-tree-delete-day" data-delete-subtask-day data-task-id="${workEscape(project.id)}" data-subtask-id="${workEscape(subtask.id)}" data-day-index="${dayIndex}">Xóa ngày</button></div>` : ""}
        </div>
        ${items.length ? `<div class="work-day-progress-items">${items.map(item => `<label class="work-day-progress-item"><input type="checkbox" data-complete-item data-task-id="${workEscape(project.id)}" ${subtaskAttr} data-day-index="${dayIndex}" data-item-id="${workEscape(item.id)}" ${item.completed ? "checked" : ""}><span style="${item.completed ? "text-decoration:line-through;opacity:.65;" : ""}">${workEscape(item.text)}</span></label>`).join("")}</div>` : `<div class="work-task-day-content">${day.content || "Chưa có đầu việc."}</div>`}
        ${workRenderSavedAttachments(day)}
      </article>`;
  };

  container.innerHTML = projects.map(project => {
    const topic = workTopics.find(item => item.id === project.topicId);
    const subtasks = (project.subtasks || []).filter(subtask => workPreviewProjectIds.has(project.id) || !workActiveSubtaskId || subtask.id === workActiveSubtaskId);
    const legacyDays = workActiveSubtaskId ? [] : (project.days || []);
    const allSubtaskItems = (project.subtasks || []).flatMap(subtask => (subtask.days || []).flatMap(day => workAIEnsureProgressItems(day)));
    const legacyItems = (project.days || []).flatMap(day => workAIEnsureProgressItems(day));
    const total = allSubtaskItems.length + legacyItems.length;
    const done = allSubtaskItems.filter(x => x.completed).length + legacyItems.filter(x => x.completed).length;
    return `
      <article class="work-task-card ${workActiveProjectId === project.id || workPreviewProjectIds.has(project.id) ? "open" : ""}" data-task-card="${workEscape(project.id)}">
        <div class="work-task-card-header">
          <button type="button" class="work-task-expand" data-project-select="${workEscape(project.id)}">
            <span class="work-task-chevron">${workActiveProjectId === project.id ? "▼" : "▶"}</span>
            <span><span class="work-task-title">${workEscape(project.title)}</span><span class="work-task-category">Mục lớn · ${subtasks.length} mục nhỏ · ${done}/${total} đầu việc hoàn thành</span></span>
          </button>
          <span class="work-status ${project.status}">${workStatusLabels[project.status] || workStatusLabels.pending}</span>
          <div class="work-task-actions"><button type="button" data-preview-project="${workEscape(project.id)}">${workPreviewProjectIds.has(project.id) ? "Đóng preview" : "Xem trước"}</button><button type="button" data-export-project-pdf="${workEscape(project.id)}">PDF</button><button type="button" data-add-subtask="${workEscape(project.id)}">＋ công việc</button><button type="button" data-edit-task="${workEscape(project.id)}">Sửa</button><button type="button" data-delete-task="${workEscape(project.id)}">Xóa</button></div>
        </div>
        <div class="work-task-details">
          ${legacyDays.length ? `<section class="work-legacy-progress"><h4>Tiến trình cũ chưa phân vào công việc</h4>${legacyDays.map((day,index)=>renderDay(project,day,index,null)).join("")}</section>` : ""}
          ${subtasks.length ? subtasks.map(subtask => {
            const childItems = (subtask.days || []).flatMap(day => workAIEnsureProgressItems(day));
            const childDone = childItems.filter(item => item.completed).length;
            return `
            <section class="work-subtask-card ${workActiveSubtaskId === subtask.id ? "selected" : ""}">
              <header class="work-subtask-header">
                <button type="button" class="work-subtask-title-btn" data-subtask-select="${workEscape(subtask.id)}" data-project-id="${workEscape(project.id)}"><span>📂</span><strong>${workEscape(subtask.title)}</strong><small>${(subtask.days || []).length} ngày · ${childDone}/${childItems.length}</small></button>
                <div class="work-subtask-actions"><button type="button" data-preview-subtask="${workEscape(subtask.id)}" data-task-id="${workEscape(project.id)}">${workPreviewSubtaskIds.has(subtask.id) ? "Đóng preview" : "Xem trước"}</button><button type="button" data-add-subtask-day data-task-id="${workEscape(project.id)}" data-subtask-id="${workEscape(subtask.id)}">＋ Ngày</button><button type="button" data-edit-subtask data-task-id="${workEscape(project.id)}" data-subtask-id="${workEscape(subtask.id)}">Sửa</button><button type="button" data-delete-subtask data-task-id="${workEscape(project.id)}" data-subtask-id="${workEscape(subtask.id)}">Xóa</button></div>
              </header>
              ${(subtask.days || []).length ? (() => {
                const days = subtask.days || [];
                const activeDate = workActiveSubtaskId === subtask.id ? (window.smartbookWorkActiveDate || "") : "";
                const activeIndex = activeDate ? days.findIndex(day => day.date === activeDate) : -1;
                const showAllDays = workPreviewProjectIds.has(project.id) || workPreviewSubtaskIds.has(subtask.id);
                const dayList = `<div class="work-subtask-days work-subtask-day-list">${days.map((day, index) => {
                  const items = workAIEnsureProgressItems(day);
                  const completed = items.filter(item => item.completed).length;
                  const isSelected = index === activeIndex;
                  const showDay = showAllDays || isSelected;
                  return `<div class="work-day-inline-row"><button type="button" class="work-day-list-item ${isSelected ? "active" : ""}" data-select-work-day data-task-id="${workEscape(project.id)}" data-subtask-id="${workEscape(subtask.id)}" data-date="${workEscape(day.date || "")}"><span class="work-day-list-date">${workEscape(day.date || "Chưa có ngày")}</span><small>${completed}/${items.length} việc hoàn thành</small><span class="work-day-list-indicator">${showAllDays ? "Preview" : isSelected ? "Đang mở" : "Xem ngày"}</span></button>${showDay ? `<div class="work-selected-day">${renderDay(project, day, index, subtask)}</div>` : ""}</div>`;
                }).join("")}</div>`;
                return dayList;
              })() : `<p class="work-no-day">Chưa có ngày tiến trình. Chọn “＋ Ngày” để thêm.</p>`}
            </section>`;
          }).join("") : (workActiveSubtaskId ? `<p class="work-no-day">Không tìm thấy công việc.</p>` : `<p class="work-no-day">Chưa có mục nhỏ. Bấm “＋ công việc” để tạo.</p>`)}
        </div>
      </article>`;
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
          ${/\.pdf(?:$|[?#])/i.test(`${item.name || ""} ${item.url || ""}`) ? `data-work-pdf-preview="${workEscape(item.displayUrl || item.url)}" data-work-pdf-name="${workEscape(item.name || "Tài liệu PDF")}"` : `target="_blank" rel="noopener noreferrer" download="${workEscape(item.name || "")}"`}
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

  const content = dayElement.querySelector("[data-day-content]").innerHTML;
  const previousItems = (() => {
    try { return JSON.parse(dayElement.dataset.progressItems || "[]"); }
    catch { return []; }
  })();
  let items = workAIReconcileProgressItems(content, previousItems);
  const dayCompleted = !!dayElement.querySelector("[data-day-completed]")?.checked;
  if (dayCompleted) items = items.map(item => ({ ...item, completed: true }));

  return {
    date: dayElement.querySelector("[data-day-date]").value,
    completed: items.length ? items.every(item => item.completed) : dayCompleted,
    items,
    content,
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
  if (workEditingLevel === "subtask") return workSaveSubtask(event);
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

    const progressTask = {
      days,
      subtasks: existingTask?.subtasks || []
    };
    const progressCounts = workAIGetTaskProgress(progressTask);
    const savedStatus =
      progressCounts.total > 0 && progressCounts.completed === progressCounts.total
        ? "completed"
        : progressCounts.total > 0
          ? "progress"
          : "pending";

    const taskData = {
      ...(existingTask || {}),
      id: taskId,
      title,
      topicId,
      status: savedStatus,
      days,
      subtasks: existingTask?.subtasks || [],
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
    days: taskData.days,
    subtasks: taskData.subtasks || []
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



async function workDeleteTask(taskId, skipConfirm = false) {
  if (!workRequireUnlocked()) return false;
  const user = auth.currentUser;

  if (!user || user.uid !== workCurrentUid) {
    workShowMessage("Vui lòng đăng nhập và kiểm tra quyền Work.");
     return false;
  }

  const task = workTasks.find(item => item.id === taskId);
  if (!task) return false;

  if (!skipConfirm && !confirm(`Bạn muốn xóa công việc "${task.title}"?`)) {
    return null;
  }

if (!workRequireUnlocked()) return false;

  // Thu thập toàn bộ media của các ngày trong công việc.
  const mediaMap = new Map();

  const mediaGroups = [
    { field: "images", category: "image" },
    { field: "videos", category: "video" },
    { field: "files", category: "file" }
  ];

  const projectDays = [
    ...(task.days || []),
    ...(task.subtasks || []).flatMap(subtask => subtask.days || [])
  ];
  projectDays.forEach(day => {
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
    if (workActiveProjectId === taskId) {
      workActiveProjectId = "all";
      workActiveSubtaskId = "";
      window.smartbookWorkActiveDate = "";
    }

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
return true;
  } catch (error) {
    console.error(
      "[Smartbook Work] Lỗi xóa công việc:",
      error
    );

    workShowMessage(
      "Không thể xóa công việc. Vui lòng thử lại."
    );
return false;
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
        days: snapshot.days || [],
        subtasks: snapshot.subtasks || []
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


// =========================================================
// SMARTBOOK AI - WORK ADAPTER
// Nội dung riêng tư chỉ xử lý cục bộ sau khi Vault mở khóa.
// =========================================================

async function workAIWaitReady(timeoutMs = 15000) {
  const started = Date.now();

  while (Date.now() - started < timeoutMs) {
    const user = auth.currentUser;

    if (!user) {
      throw new Error("Vui lòng đăng nhập trước khi sử dụng AI Work.");
    }

    if (!isVaultUnlocked()) {
      throw new Error("Vault đang khóa. Anh mở Vault rồi thử lại.");
    }

    if (
      workCurrentUid === user.uid &&
      workAccessGranted &&
      workAIDataLoadedUid === user.uid
    ) {
      return true;
    }

    await new Promise(resolve => setTimeout(resolve, 100));
  }

  if (
    auth.currentUser &&
    workCurrentUid === auth.currentUser.uid &&
    !workAccessGranted
  ) {
    throw new Error("Tài khoản chưa được cấp quyền Work hoặc quyền chưa đồng bộ.");
  }

  throw new Error("Work chưa tải xong dữ liệu.Kiểm tra Vault và kết nối rồi thử lại.");
}

function workAIPlainText(html = "") {
  const el = document.createElement("div");
  el.innerHTML = String(html || "");

  el.querySelectorAll("script,style,noscript")
    .forEach(node => node.remove());

  // Giữ ranh giới giữa các đoạn để danh sách không bị dính chữ.
  el.querySelectorAll("br").forEach(node => {
    node.replaceWith(document.createTextNode("\n"));
  });

  el.querySelectorAll(
    "p,div,li,h1,h2,h3,h4,h5,h6,blockquote,pre,tr"
  ).forEach(node => {
    node.appendChild(document.createTextNode("\n"));
  });

  return (el.textContent || "")
    .split(/\r?\n/)
    .map(line => line.replace(/[\t ]+/g, " ").trim())
    .filter(Boolean)
    .join("\n");
}

function workAITextToHtml(text = "") {
  return String(text)
    .split(/\r?\n/)
    .map(line =>
      line.trim()
        ? `<p>${workEscape(line)}</p>`
        : "<p><br></p>"
    )
    .join("");
}

function workAIIsValidDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(value || ""))) {
    return false;
  }

  const [year, month, day] = String(value).split("-").map(Number);
  const date = new Date(Date.UTC(year, month - 1, day));

  return date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day;
}

function workAITopicName(task) {
  return workTopics.find(topic => topic.id === task.topicId)?.name
    || "Chưa phân loại";
}

function workAIChoice(task, dayIndex = null, subtask = null) {
  const days = subtask?.days || task.days || [];
  const day = dayIndex === null ? days[days.length - 1] : days[dayIndex];
  return {
    id: task.id,
    taskId: task.id,
    title: task.title || "Công việc lớn chưa có tên",
    topic: workAITopicName(task),
    statusLabel: workStatusLabels[task.status] || workStatusLabels.pending,
    subtaskId: subtask?.id || "",
    subtaskTitle: subtask?.title || "",
    subtaskCount: Array.isArray(task.subtasks) ? task.subtasks.length : 0,
    date: day?.date || "",
    dayIndex,
    excerpt: workAIPlainText(day?.content || "").slice(0, 140)
  };
}

function workAIResolveTask(args = {}) {
  if (args.taskId) {
    const task = workTasks.find(item => item.id === args.taskId);
    return task ? { task } : { error: "Không tìm thấy dự án/đề tài được chọn." };
  }

  const query = String(args.query || args.projectTitle || "").trim().toLocaleLowerCase("vi");
  if (!query) return { error: "Anh cho em tên hoặc từ khóa để xác định mục lớn nhé." };

  const exact = workTasks.filter(task => String(task.title || "").trim().toLocaleLowerCase("vi") === query);
  if (exact.length === 1) return { task: exact[0] };
  if (exact.length > 1) return { ambiguous: true, choices: exact.slice(0, 10).map(task => workAIChoice(task)) };

  const matches = workTasks.filter(task => {
    const childText = (task.subtasks || []).map(subtask => [subtask.title, ...(subtask.days || []).flatMap(day => [day.date, workAIPlainText(day.content)])].join(" ")).join(" ");
    const haystack = [task.title, workAITopicName(task), ...(task.days || []).flatMap(day => [day.date, workAIPlainText(day.content)]), childText].join(" ").toLocaleLowerCase("vi");
    return haystack.includes(query);
  });
  if (!matches.length) return { error: `Không tìm thấy dự án/đề tài phù hợp với “${args.query || args.projectTitle}”.` };
  if (matches.length > 1) return { ambiguous: true, choices: matches.slice(0, 10).map(task => workAIChoice(task)) };
  return { task: matches[0] };
}

function workAIResolveSubtask(task, args = {}) {
  const subtasks = Array.isArray(task?.subtasks) ? task.subtasks : [];
  const id = String(args.subtaskId || "").trim();
  const title = String(args.subtaskTitle || args.subtask || "").trim();

  if (!id && !title) {
    return { error: `Bạn chọn công việc trong dự án/đề tài “${task.title}” trước khi thao tác với ngày và đầu việc.` };
  }

  let matches = id
    ? subtasks.filter(item => item.id === id)
    : subtasks.filter(item => String(item.title || "").trim().toLocaleLowerCase("vi") === title.toLocaleLowerCase("vi"));

  if (!matches.length && title) {
    const q = workAINormalizeProgressText(title);
    matches = subtasks.filter(item => workAIProgressTextMatches(item.title || "", q));
  }

  if (matches.length !== 1) {
    return {
      error: matches.length > 1
        ? `Có nhiều công việc gần giống “${title}”. Bạn chọn đúng công việc nhé.`
        : `Không tìm thấy công việc “${title || id}” trong dự án/đề tài “${task.title}”.`,
      ambiguous: matches.length > 1,
      choices: matches.map(item => ({ id: item.id, taskId: task.id, title: item.title, excerpt: `Dự án/đề tài: ${task.title}`, subtaskId: item.id, subtaskTitle: item.title }))
    };
  }

  const subtask = matches[0];
  if (!Array.isArray(subtask.days)) subtask.days = [];
  return { subtask, days: subtask.days, legacy: false };
}

function workAISetProgressScope(task, scope, days) {
  if (scope?.subtask) scope.subtask.days = days;
  else task.days = days;
}

function workAIParseProgressItems(content = "", previousItems = []) {
  const plain = workAIPlainText(content);
  const lines = plain.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  const previousByText = new Map();
  (Array.isArray(previousItems) ? previousItems : []).forEach(item => {
    const key = workAINormalizeProgressText(item.text || "");
    if (!key) return;
    if (!previousByText.has(key)) previousByText.set(key, []);
    previousByText.get(key).push(item);
  });
  return lines.map(text => {
    const key = workAINormalizeProgressText(text);
    const previous = previousByText.get(key)?.shift();
    return {
      id: previous?.id || workMakeId(),
      text,
      completed: previous?.completed === true
    };
  });
}

function workAIReconcileProgressItems(content = "", previousItems = []) {
  return workAIParseProgressItems(content, previousItems);
}

function workAIEnsureProgressItems(day) {
  if (!day || typeof day !== "object") return [];
  if (Array.isArray(day.items)) {
    day.items = day.items
      .filter(item => item && typeof item.text === "string" && item.text.trim())
      .map(item => ({
        id: item.id || workMakeId(),
        text: item.text.trim(),
        completed: item.completed === true
      }));
    return day.items;
  }
  day.items = workAIParseProgressItems(day.content || "");
  if (day.completed === true) {
    day.items = day.items.map(item => ({ ...item, completed: true }));
  }
  return day.items;
}

function workAISyncProgressContent(day) {
  const items = workAIEnsureProgressItems(day);
  day.content = workAITextToHtml(items.map(item => item.text).join("\n"));
  day.completed = items.length > 0 && items.every(item => item.completed === true);
}

function workAIGetTaskProgress(task) {
  let total = 0;
  let completed = 0;
  const dayGroups = [task.days || [], ...(task.subtasks || []).map(item => item.days || [])];
  dayGroups.flat().forEach(day => {
    const items = workAIEnsureProgressItems(day);
    if (items.length) {
      total += items.length;
      completed += items.filter(item => item.completed).length;
    } else if (day.completed === true) {
      total += 1;
      completed += 1;
    }
  });
  return { total, completed };
}

function workAIRefreshTaskStatus(task) {
  const progress = workAIGetTaskProgress(task);
  if (progress.total > 0 && progress.completed === progress.total) task.status = "completed";
  else if (progress.total > 0) task.status = "progress";
  else task.status = "pending";
  return progress;
}

function workAIFormatDay(day, index) {
  const items = workAIEnsureProgressItems(day);
  return {
    index,
    id: day.id || "",
    date: day.date || "",
    completed: items.length ? items.every(item => item.completed) : day.completed === true,
    items: items.map(item => ({ id: item.id, text: item.text, completed: item.completed === true })),
    content: workAIPlainText(day.content || ""),
    attachments: {
      images: (day.images || []).length,
      videos: (day.videos || []).length,
      files: (day.files || []).length
    },
    links: (day.links || []).map(link => ({ title: link.title || "", url: link.url || "" }))
  };
}

function workAIFormatTask(task) {
  const progress = workAIGetTaskProgress(task);
  return {
    id: task.id,
    title: task.title || "",
    topic: workAITopicName(task),
    status: task.status || "pending",
    statusLabel: workStatusLabels[task.status] || workStatusLabels.pending,
    totalItems: progress.total,
    completedItems: progress.completed,
    days: (task.days || []).map(workAIFormatDay),
    subtasks: (task.subtasks || []).map(subtask => {
      const days = (subtask.days || []).map(workAIFormatDay);
      const totalItems = days.reduce((sum, day) => sum + (day.items?.length || 0), 0);
      const completedItems = days.reduce((sum, day) => sum + (day.items || []).filter(item => item.completed).length, 0);
      return {
        id: subtask.id,
        title: subtask.title || "",
        status: totalItems > 0 && completedItems === totalItems ? "completed" : totalItems > 0 ? "progress" : "pending",
        totalItems,
        completedItems,
        days
      };
    })
  };
}

function workAIResolveTopic(args, currentTopicId = "") {
  if (Object.prototype.hasOwnProperty.call(args, "topic")) {
    const name = String(args.topic || "").trim();

    if (!name) return { topicId: "" };

    const found = workTopics.filter(topic =>
      topic.name.toLocaleLowerCase("vi") === name.toLocaleLowerCase("vi")
    );

    if (found.length !== 1) {
      return {
        error: found.length
          ? "Có nhiều dự án trùng tên."
          : `Không tìm thấy dự án “${name}”.`
      };
    }

    return { topicId: found[0].id };
  }

  return { topicId: currentTopicId || "" };
}

async function workAISaveTaskObject(task, uid) {
  if (
    !workRequireUnlocked(false) ||
    !workAccessGranted ||
    workCurrentUid !== uid ||
    auth.currentUser?.uid !== uid
  ) {
    throw new Error("Tài khoản hoặc Vault đã thay đổi. Không thể lưu.");
  }

  task.updatedAt = Date.now();

  await workPersistTask(task);

  if (
    !workRequireUnlocked(false) ||
    workCurrentUid !== uid ||
    auth.currentUser?.uid !== uid
  ) {
    throw new Error("Vault hoặc tài khoản đã thay đổi trong khi lưu.");
  }

  const index = workTasks.findIndex(item => item.id === task.id);

  if (index >= 0) {
    workTasks[index] = task;
  }

  workRenderAll();
}

async function workAISearch(args = {}) {
  await workAIWaitReady();

  const query = String(args.query || "")
    .trim()
    .toLocaleLowerCase("vi");

  const status = String(args.status || "all");

  const topic = String(args.topic || "")
    .trim()
    .toLocaleLowerCase("vi");

  const results = workTasks.filter(task => {
    if (status !== "all" && task.status !== status) return false;

    if (
      topic &&
      !workAITopicName(task).toLocaleLowerCase("vi").includes(topic)
    ) {
      return false;
    }

    if (!query) return true;

    const text = [
      task.title,
      workAITopicName(task),
      ...(task.days || []).flatMap(day => [day.date, workAIPlainText(day.content)]),
      ...(task.subtasks || []).flatMap(subtask => [subtask.title, ...(subtask.days || []).flatMap(day => [day.date, workAIPlainText(day.content)])])
    ].join(" ").toLocaleLowerCase("vi");

    return text.includes(query);
  }).slice(0, 20);

  return {
    ok: true,
    message: results.length
      ? `Tìm thấy ${results.length} công việc.`
      : "Không tìm thấy công việc phù hợp.",
    results: results.map(task => workAIChoice(task))
  };
}

async function workAIRead(args = {}) {
  await workAIWaitReady();
  const found = workAIResolveTask(args);
  if (found.ambiguous) return { ok: false, ambiguous: true, message: "Có nhiều dự án phù hợp. Bạn chọn một dự án nhé.", choices: found.choices };
  if (!found.task) return { ok: false, message: found.error };
  const task = workAIFormatTask(found.task);
  let selectedSubtask = null;
  if (args.subtaskId || args.subtaskTitle || args.subtask) {
    const scope = workAIResolveSubtask(found.task, args);
    if (scope.error) return { ok: false, ambiguous: scope.ambiguous, choices: scope.choices, message: scope.error };
    selectedSubtask = task.subtasks.find(x => x.id === scope.subtask.id) || null;
    if (args.date && selectedSubtask) {
      selectedSubtask.days = selectedSubtask.days.filter(day => day.date === args.date);
      if (!selectedSubtask.days.length) return { ok: false, message: `công việc “${selectedSubtask.title}” chưa có tiến trình ngày ${args.date}.` };
    }
  }
  if (args.date && !selectedSubtask) {
    return { ok: false, message: `dự án “${task.title}” có các công việc bên dưới. Bạn chọn công việc cần xem ngày ${args.date} nhé.` };
  }
  return { ok: true, message: selectedSubtask ? `Đây là công việc “${selectedSubtask.title}” trong “${task.title}”.` : "Đây là cấu trúc dự án và các công việc.", task, subtask: selectedSubtask ? { id: selectedSubtask.id, title: selectedSubtask.title } : null, date: args.date || "" };
}

async function workAICreate(args = {}) {
  await workAIWaitReady();

  const title = String(args.title || "").trim();

  if (!title) {
    return {
      ok: false,
      message: "Bạn cho biết tên công việc cần tạo nhé."
    };
  }

  const duplicate = workTasks.find(task =>
    String(task.title || "").trim().toLocaleLowerCase("vi") ===
    title.toLocaleLowerCase("vi")
  );
  if (duplicate) {
    return {
      ok: true,
      message: `Công việc “${duplicate.title}” đã tồn tại nên mình không tạo bản trùng.`,
      task: workAIFormatTask(duplicate)
    };
  }

  const topic = workAIResolveTopic(args);

  if (topic.error) {
    return { ok: false, message: topic.error };
  }

  const uid = auth.currentUser.uid;
  const now = Date.now();

  const status = [
    "pending",
    "progress",
    "completed"
  ].includes(args.status)
    ? args.status
    : "pending";

  // Công việc lớn mới luôn bắt đầu với danh sách ngày rỗng.
// Nội dung từng ngày chỉ được tạo bằng work_add_progress.
const days = [];

  const task = {
    id: workMakeId(),
    title,
    topicId: topic.topicId,
    status,
    days,
    subtasks: [],
    createdAt: now,
    updatedAt: now
  };

  try {
    const envelope = await workEncryptRecord({
      title,
      topicId: task.topicId,
      status,
      days,
      subtasks: task.subtasks
    }, uid, task.id, "task");

    if (
      !workRequireUnlocked(false) ||
      !workAccessGranted ||
      workCurrentUid !== uid ||
      auth.currentUser?.uid !== uid
    ) {
      throw new Error("Vault hoặc tài khoản đã thay đổi. Công việc chưa được lưu.");
    }

    workTasks.push(task);
    workRenderAll();

    try {
      await set(
        ref(rtdb, `work/${uid}/tasks/${task.id}`),
        {
          id: task.id,
          createdAt: now,
          updatedAt: now,
          content: envelope
        }
      );
    } catch (error) {
      workTasks = workTasks.filter(item => item.id !== task.id);
      workRenderAll();
      throw error;
    }

    recordVaultActivity();

    return {
      ok: true,
      message: `Đã tạo công việc “${title}”.`,
      task: workAIFormatTask(task)
    };

  } catch (error) {
    console.error("[Smartbook Work AI] Create failed:", error);

    return {
      ok: false,
      message: error?.message || "Không thể tạo công việc."
    };
  }
}

async function workAIUpdate(args = {}) {
  await workAIWaitReady();

  const found = workAIResolveTask(args);

  if (found.ambiguous) {
    return {
      ok: false,
      ambiguous: true,
      message: "Có nhiều công việc phù hợp. Anh chọn một công việc nhé.",
      choices: found.choices
    };
  }

  if (!found.task) {
    return { ok: false, message: found.error };
  }

  const task = JSON.parse(JSON.stringify(found.task));
  let changed = false;

  if (Object.prototype.hasOwnProperty.call(args, "title")) {
    const title = String(args.title || "").trim();

    if (!title) {
      return { ok: false, message: "Tên công việc không được để trống." };
    }

    task.title = title;
    changed = true;
  }

  const topic = workAIResolveTopic(args, task.topicId);

  if (topic.error) {
    return { ok: false, message: topic.error };
  }

  if (topic.topicId !== task.topicId) {
    task.topicId = topic.topicId;
    changed = true;
  }

  if (Object.prototype.hasOwnProperty.call(args, "status")) {
    if (!["pending", "progress", "completed"].includes(args.status)) {
      return { ok: false, message: "Trạng thái không hợp lệ." };
    }

    task.status = args.status;
    changed = true;
  }

  if (!changed) {
    return {
      ok: false,
      message: "Bạn cho biết trường cần sửa: tên, dự án hoặc trạng thái."
    };
  }

  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);

    return {
      ok: true,
      message: `Đã cập nhật công việc “${task.title}”.`,
      task: workAIFormatTask(task)
    };

  } catch (error) {
    console.error("[Smartbook Work AI] Update failed:", error);

    return {
      ok: false,
      message: error?.message || "Không thể cập nhật công việc."
    };
  }
}

async function workAIAddProgress(args = {}) {
  await workAIWaitReady();
  const found = workAIResolveTask(args);
  if (found.ambiguous) return { ok: false, ambiguous: true, message: "Có nhiều dự án/đề tài phù hợp. Bạn chọn một mục nhé.", choices: found.choices };
  if (!found.task) return { ok: false, message: found.error };

  const content = String(args.content || "").trim();
  if (!content && args.createDay !== true) return { ok: false, message: "Bạn cung cấp đầu việc hoặc nói rõ ngày cần tạo nhé." };

  const task = JSON.parse(JSON.stringify(found.task));
  const scope = workAIResolveSubtask(task, args);
  if (scope.error) return { ok: false, ambiguous: scope.ambiguous, choices: scope.choices, message: scope.error };
  let days = scope.days || [];
  if (scope.subtask && !args.date) {
    return { ok: false, message: `công việc “${scope.subtask.title}” đã được chọn. Bạn cho mình ngày cần thêm đầu việc nhé.` };
  }
  const datedDays = days.filter(day => workAIIsValidDate(day.date)).sort((a, b) => b.date.localeCompare(a.date));
  const latestActive = datedDays.find(day => {
    const items = workAIEnsureProgressItems(day);
    return !items.length || !items.every(item => item.completed);
  });
  let date = latestActive?.date || datedDays[0]?.date || "";
  if (args.date) {
    if (!workAIIsValidDate(args.date)) return { ok: false, message: "Ngày không hợp lệ. Bạn kiểm tra lại nhé." };
    date = args.date;
  }
  if (!date) return { ok: false, message: "Bạn cho mình ngày cần thêm đầu việc trong công việc này nhé." };

  const matches = days.map((day, index) => ({ day, index })).filter(x => x.day.date === date);
  if (matches.length > 1) return { ok: false, message: `công việc này đang có nhiều bản ghi ngày ${date}. mình chưa thêm để tránh ghi nhầm.` };
  const html = content ? workAITextToHtml(content) : "";
  if (matches.length === 1) {
    if (args.createDay === true && !content) return { ok: false, message: `Ngày ${date} đã tồn tại trong công việc này.` };
    const day = days[matches[0].index];
    if (content) {
      const oldItems = workAIEnsureProgressItems(day);
      const added = workAIParseProgressItems(html).map(item => ({ ...item, completed: args.completed === true }));
      day.items = [...oldItems, ...added];
      workAISyncProgressContent(day);
    }
  } else {
    const items = content ? workAIParseProgressItems(html).map(item => ({ ...item, completed: args.completed === true })) : [];
    days.push({ id: workMakeId(), date, completed: false, items, content: html, images: [], videos: [], files: [], links: [] });
  }
  days.sort((a, b) => String(a.date || "").localeCompare(String(b.date || "")));
  workAISetProgressScope(task, scope, days);
  workAIRefreshTaskStatus(task);
  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);
    const subtask = scope.subtask ? (task.subtasks || []).find(x => x.id === scope.subtask.id) : null;
    const scopeLabel = subtask ? ` trong công việc “${subtask.title}”` : ` trong dự án “${task.title}”`;
    const message = content
      ? `Đã thêm đầu việc vào ngày ${date}${scopeLabel}.`
      : `Đã tạo ngày ${date}${scopeLabel}.`;
    return { ok: true, message, task: workAIFormatTask(task), subtask: subtask ? { id: subtask.id, title: subtask.title } : null, date };
  } catch (error) {
    console.error("[Smartbook Work AI] Add day tasks failed:", error);
    return { ok: false, message: error?.message || "Không thể thêm đầu việc." };
  }
}

async function workAIAddProgressDays(args = {}) {
  await workAIWaitReady();

  const found = workAIResolveTask(args);

  if (found.ambiguous) {
    return {
      ok: false,
      ambiguous: true,
      message: "Có nhiều dự án phù hợp. Bạn chọn đúng dự án nhé.",
      choices: found.choices
    };
  }

  if (!found.task) {
    return { ok: false, message: found.error };
  }

  const dates = [
    ...new Set(
      (Array.isArray(args.dates) ? args.dates : [])
        .filter(workAIIsValidDate)
    )
  ].sort();

  if (!dates.length) {
    return {
      ok: false,
      message: "Mình chưa xác định được ngày hợp lệ cần tạo."
    };
  }

  const task = JSON.parse(JSON.stringify(found.task));

  const scope = workAIResolveSubtask(task, args);

  if (scope.error) {
    return {
      ok: false,
      ambiguous: scope.ambiguous,
      choices: scope.choices,
      message: scope.error
    };
  }

  const days = Array.isArray(scope.days) ? scope.days : [];

  const existing = new Set(
    days.map(day => String(day.date || ""))
  );

  const created = [];
  const skipped = [];

  for (const date of dates) {
    if (existing.has(date)) {
      skipped.push(date);
      continue;
    }

    days.push({
      id: workMakeId(),
      date,
      completed: false,
      items: [],
      content: "",
      images: [],
      videos: [],
      files: [],
      links: []
    });

    existing.add(date);
    created.push(date);
  }

  if (!created.length) {
    return {
      ok: true,
      message: `Các ngày được yêu cầu đã tồn tại trong công việc “${scope.subtask.title}”.`,
      task: workAIFormatTask(task),
      subtask: {
        id: scope.subtask.id,
        title: scope.subtask.title
      },
      dates: [],
      skipped
    };
  }

  days.sort((a, b) =>
    String(a.date || "").localeCompare(String(b.date || ""))
  );

  workAISetProgressScope(task, scope, days);
  workAIRefreshTaskStatus(task);

  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);

    const skippedText = skipped.length
      ? ` Bỏ qua ${skipped.length} ngày đã tồn tại.`
      : "";

    return {
      ok: true,
      message: `Đã tạo ${created.length} ngày trong công việc “${scope.subtask.title}”: ${created.join(", ")}.${skippedText}`,
      task: workAIFormatTask(task),
      subtask: {
        id: scope.subtask.id,
        title: scope.subtask.title
      },
      dates: created,
      skipped
    };

  } catch (error) {
    console.error(
      "[Smartbook Work AI] Add multiple days failed:",
      error
    );

    return {
      ok: false,
      message: error?.message || "Không thể tạo các ngày."
    };
  }
}

async function workAIUpdateProgress(args = {}) {
  await workAIWaitReady();
  const found = workAIResolveTask(args);
  if (found.ambiguous) return { ok: false, ambiguous: true, message: "Có nhiều dự án/đề tài phù hợp. Bạn chọn đúng mục nhé.", choices: found.choices };
  if (!found.task) return { ok: false, message: found.error };
  const task = JSON.parse(JSON.stringify(found.task));
  const scope = workAIResolveSubtask(task, args);
  if (scope.error) return { ok: false, ambiguous: scope.ambiguous, choices: scope.choices, message: scope.error };
  const days = scope.days || [];
  let index = Number.isInteger(args.dayIndex) ? args.dayIndex : -1;
  if (args.date) {
    if (!workAIIsValidDate(args.date)) return { ok: false, message: "Ngày cần sửa không hợp lệ. Dùng YYYY-MM-DD nhé." };
    const matches = days.map((day, i) => ({ day, i })).filter(x => x.day.date === args.date);
    if (matches.length !== 1) return { ok: false, ambiguous: matches.length > 1, message: matches.length > 1 ? "Có nhiều tiến trình cùng ngày. Anh chọn đúng tiến trình nhé." : `Không tìm thấy ngày ${args.date} trong mục đã chọn.` };
    index = matches[0].i;
  }
  if (index < 0 || index >= days.length) return { ok: false, message: "Không tìm thấy ngày cần sửa. Bạn chọn hoặc cung cấp ngày nhé." };
  const day = days[index];
  let changed = false;
  if (typeof args.content === "string" && args.content.trim()) {
    const oldItems = workAIEnsureProgressItems(day);
    day.content = workAITextToHtml(args.content);
    day.items = workAIReconcileProgressItems(day.content, oldItems);
    changed = true;
  }
  if (typeof args.completed === "boolean") {
    const items = workAIEnsureProgressItems(day);
    if (items.length) day.items = items.map(item => ({ ...item, completed: args.completed }));
    day.completed = args.completed;
    changed = true;
  }
  if (typeof args.newDate === "string" && args.newDate.trim()) {
    if (!workAIIsValidDate(args.newDate)) return { ok: false, message: "Ngày mới không hợp lệ. Dùng YYYY-MM-DD nhé." };
    if (days.some((item, dayIndex) => dayIndex !== index && item.date === args.newDate)) return { ok: false, message: `công việc đã có ngày ${args.newDate}. Không thể tạo ngày trùng.` };
    day.date = args.newDate;
    changed = true;
  }
  if (!changed) return { ok: false, message: "Bạn cho biết nội dung mới hoặc trạng thái của ngày cần sửa nhé." };
  days.sort((a, b) => String(a.date || "").localeCompare(String(b.date || "")));
  workAISetProgressScope(task, scope, days);
  workAIRefreshTaskStatus(task);
  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);
    const subtask = scope.subtask ? { id: scope.subtask.id, title: scope.subtask.title } : null;
    return { ok: true, message: `Đã cập nhật ngày ${day.date || "đã chọn"}${subtask ? ` trong công việc “${subtask.title}”` : ""}.`, task: workAIFormatTask(task), subtask, date: day.date || "" };
  } catch (error) {
    console.error("[Smartbook Work AI] Update day failed:", error);
    return { ok: false, message: error?.message || "Không thể cập nhật ngày." };
  }
}

async function workAIUpdateProgressItem(args = {}) {
  await workAIWaitReady();
  const found = workAIResolveTask(args);
  if (found.ambiguous) return { ok: false, ambiguous: true, message: "Có nhiều dự án phù hợp. Bạn chọn đúng mục nhé.", choices: found.choices };
  if (!found.task) return { ok: false, message: found.error };
  const task = JSON.parse(JSON.stringify(found.task));
  const scope = workAIResolveSubtask(task, args);
  if (scope.error) return { ok: false, ambiguous: scope.ambiguous, choices: scope.choices, message: scope.error };
  const days = scope.days || [];
  let selectedDayIndex = Number.isInteger(args.dayIndex) ? args.dayIndex : -1;
  if (args.date) {
    if (!workAIIsValidDate(args.date)) return { ok: false, message: "Ngày cần sửa không hợp lệ. Dùng YYYY-MM-DD nhé." };
    const matches = days.map((day, index) => ({ day, index })).filter(x => x.day.date === args.date);
    if (matches.length !== 1) return { ok: false, ambiguous: matches.length > 1, message: matches.length ? "Có nhiều bản ghi cùng ngày. Anh cần xác định rõ hơn." : `Không tìm thấy ngày ${args.date} trong mục đã chọn.` };
    selectedDayIndex = matches[0].index;
  }
  const targetText = workAINormalizeProgressText(args.itemText || "");
  const itemId = typeof args.itemId === "string" ? args.itemId : "";
  const itemNumber = Number.isInteger(args.itemNumber) && args.itemNumber > 0 ? args.itemNumber : 0;
  const candidates = [];
  days.forEach((day, dayIndex) => {
    if (selectedDayIndex >= 0 && dayIndex !== selectedDayIndex) return;
    const items = workAIEnsureProgressItems(day);
    let matches = [];
    if (itemId) matches = items.filter(item => item.id === itemId);
    else if (targetText) {
      const exact = items.filter(item => workAINormalizeProgressText(item.text) === targetText);
      matches = exact.length ? exact : items.filter(item => workAIProgressTextMatches(item.text, targetText));
    } else if (itemNumber) {
      const item = items[itemNumber - 1];
      if (item) matches = [item];
    }
    matches.forEach(item => candidates.push({ dayIndex, day, item }));
  });
  if (!targetText && !itemId && !itemNumber) return { ok: false, message: "Bạn nêu số thứ tự hoặc nội dung đầu việc nhé." };
  if (candidates.length !== 1) {
    if (candidates.length > 1) return { ok: false, ambiguous: true, message: "Đầu việc xuất hiện ở nhiều ngày. Anh chọn ngày cần cập nhật nhé.", choices: candidates.map(c => ({ ...workAIChoice(task, c.dayIndex, scope.subtask), subtaskId: scope.subtask?.id || "", subtaskTitle: scope.subtask?.title || "", title: `${task.title} · ${scope.subtask?.title || "Tiến trình chung"} · ${c.day.date} · ${c.item.text}` })) };
    return { ok: false, message: "Không tìm thấy đầu việc cần cập nhật. Không có dữ liệu nào bị thay đổi." };
  }
  const { day, item } = candidates[0];
  let changed = false;
  if (typeof args.newText === "string") {
    if (!args.newText.trim()) return { ok: false, message: "Nội dung mới không được để trống." };
    item.text = args.newText.trim();
    changed = true;
  }
  if (typeof args.completed === "boolean") { item.completed = args.completed; changed = true; }
  if (!changed) return { ok: false, message: "Bạn cho biết cần đánh dấu hoàn thành hay sửa nội dung đầu việc nhé." };
  day.items = workAIEnsureProgressItems(day);
  workAISyncProgressContent(day);
  workAISetProgressScope(task, scope, days);
  workAIRefreshTaskStatus(task);
  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);
    return { ok: true, message: `Đã cập nhật đầu việc “${item.text}” trong ngày ${day.date || "đã chọn"}.`, task: workAIFormatTask(task), subtask: scope.subtask ? { id: scope.subtask.id, title: scope.subtask.title } : null, date: day.date || "" };
  } catch (error) {
    console.error("[Smartbook Work AI] Update item failed:", error);
    return { ok: false, message: error?.message || "Không thể cập nhật đầu việc." };
  }
}

function workAINormalizeProgressText(value = "") {
  return String(value || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .toLocaleLowerCase("vi")
    .replace(/^\s*(?:(?:\d+)[.)\-:]|[-*•])\s*/, "")
    .replace(/[^a-z0-9\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function workAIProgressTextMatches(candidateText = "", requestedText = "") {
  const candidate = workAINormalizeProgressText(candidateText);
  const requested = workAINormalizeProgressText(requestedText);
  if (!candidate || !requested) return false;
  if (candidate === requested || candidate.includes(requested)) return true;
  const words = requested.split(" ").filter(word => word.length > 1);
  return words.length > 0 && words.every(word => candidate.split(" ").includes(word));
}

// Khớp xóa đầu việc nghiêm ngặt hơn tìm kiếm thông thường: giữ cả token
// một ký tự (A/B/C) và chỉ chấp nhận cụm từ nguyên vẹn theo ranh giới từ.
function workAIRemovalTextMatches(candidateText = "", requestedText = "") {
  const candidate = workAINormalizeProgressText(candidateText);
  const requested = workAINormalizeProgressText(requestedText);
  if (!candidate || !requested) return false;
  return candidate === requested || (` ${candidate} `).includes(` ${requested} `);
}

function workAIEditDistance(a = "", b = "") {
  const left = workAINormalizeProgressText(a);
  const right = workAINormalizeProgressText(b);
  const row = Array.from({ length: right.length + 1 }, (_, i) => i);
  for (let i = 1; i <= left.length; i++) {
    let diagonal = row[0];
    row[0] = i;
    for (let j = 1; j <= right.length; j++) {
      const above = row[j];
      row[j] = Math.min(
        row[j] + 1,
        row[j - 1] + 1,
        diagonal + (left[i - 1] === right[j - 1] ? 0 : 1)
      );
      diagonal = above;
    }
  }
  return row[right.length];
}

async function workAIRemoveProgressItem(args = {}) {
  await workAIWaitReady();
  const found = workAIResolveTask(args);
  if (found.ambiguous) return { ok: false, ambiguous: true, message: "Có nhiều dự án phù hợp. Bạn chọn đúng mục nhé.", choices: found.choices };
  if (!found.task) return { ok: false, message: found.error };
  const target = workAINormalizeProgressText(args.itemText || "");
  const itemId = String(args.itemId || "").trim();
  const itemNumber = Number.isInteger(args.itemNumber) && args.itemNumber > 0 ? args.itemNumber : 0;
  if (!target && !itemNumber && !itemId) return { ok: false, message: "Bạn cho biết số thứ tự hoặc nội dung đầu việc cần xóa nhé." };
  const task = JSON.parse(JSON.stringify(found.task));
  const scope = workAIResolveSubtask(task, args);
  if (scope.error) return { ok: false, ambiguous: scope.ambiguous, choices: scope.choices, message: scope.error };
  const days = scope.days || [];
  let dayIndex = Number.isInteger(args.dayIndex) ? args.dayIndex : -1;
  if (args.date) {
    if (!workAIIsValidDate(args.date)) return { ok: false, message: "Ngày cần xóa không hợp lệ. Dùng YYYY-MM-DD nhé." };
    const matches = days.map((day, index) => ({ day, index })).filter(x => x.day.date === args.date);
    if (matches.length !== 1) return { ok: false, message: matches.length ? "Có nhiều bản ghi cùng ngày. Anh xác định rõ hơn nhé." : "Không tìm thấy ngày cần xóa." };
    dayIndex = matches[0].index;
  }
  const getMatches = day => {
    const items = workAIEnsureProgressItems(day);
    if (itemId && !target) return items.filter(item => item.id === itemId);
    if (target) return items.filter(item => workAIRemovalTextMatches(item.text, target));
    if (itemNumber) return items[itemNumber - 1] ? [items[itemNumber - 1]] : [];
    return [];
  };
  if (dayIndex < 0) {
    const matchingDays = days.map((day, index) => ({ index, matches: getMatches(day) })).filter(x => x.matches.length);
    if (matchingDays.length !== 1) return { ok: false, message: matchingDays.length > 1 ? "Đầu việc xuất hiện ở nhiều ngày. Anh cho em ngày cụ thể nhé." : "Không tìm thấy đầu việc cần xóa." };
    dayIndex = matchingDays[0].index;
  }
  if (dayIndex < 0 || dayIndex >= days.length) return { ok: false, message: "Không tìm thấy ngày chứa đầu việc." };
  const day = days[dayIndex];
  const matches = getMatches(day);
  if (matches.length !== 1) return { ok: false, message: matches.length > 1 ? "Có nhiều đầu việc gần giống. Anh ghi rõ hơn để tránh xóa nhầm." : "Không tìm thấy đầu việc cần xóa." };
  const removed = matches[0];
  day.items = workAIEnsureProgressItems(day).filter(item => item.id !== removed.id);
  const allNumbered = day.items.length > 0 && day.items.every(item => /^\s*\d+[.)]\s+/.test(item.text || ""));
  if (allNumbered) {
    day.items = day.items.map((item, index) => ({
      ...item,
      text: item.text.replace(/^\s*\d+([.)])\s+/, `${index + 1}$1 `)
    }));
  }
  workAISyncProgressContent(day);
  workAISetProgressScope(task, scope, days);
  workAIRefreshTaskStatus(task);
  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);
    return { ok: true, message: `Đã xóa riêng đầu việc “${removed.text}” trong ngày ${day.date || "đã chọn"}.`, task: workAIFormatTask(task), subtask: scope.subtask ? { id: scope.subtask.id, title: scope.subtask.title } : null, date: day.date || "" };
  } catch (error) {
    console.error("[Smartbook Work AI] Remove item failed:", error);
    return { ok: false, message: error?.message || "Không thể xóa đầu việc." };
  }
}

async function workAIDeleteProgress(args = {}) {
  await workAIWaitReady();
  const found = workAIResolveTask(args);
  if (found.ambiguous) return { ok: false, ambiguous: true, message: "Có nhiều dự án phù hợp. Bạn chọn đúng mục nhé.", choices: found.choices };
  if (!found.task) return { ok: false, message: found.error };
  const task = JSON.parse(JSON.stringify(found.task));
  const scope = workAIResolveSubtask(task, args);
  if (scope.error) return { ok: false, ambiguous: scope.ambiguous, choices: scope.choices, message: scope.error };
  const days = scope.days || [];
  let index = Number.isInteger(args.dayIndex) ? args.dayIndex : -1;
  if (args.date) {
    if (!workAIIsValidDate(args.date)) return { ok: false, message: "Ngày cần xóa không hợp lệ. Dùng YYYY-MM-DD nhé." };
    const matches = days.map((day, i) => ({ day, i })).filter(x => x.day.date === args.date);
    if (matches.length > 1) return { ok: false, ambiguous: true, message: "Có nhiều bản ghi cùng ngày. Anh chọn đúng ngày nhé." };
    if (matches.length === 1) index = matches[0].i;
  }
  if (index < 0 || index >= days.length) return { ok: false, message: "Không tìm thấy ngày cần xóa trong mục đã chọn." };
  const day = days[index];
  const date = day.date || "không rõ ngày";
  const media = [];
  for (const [field, category] of [["images", "image"], ["videos", "video"], ["files", "file"]]) {
    (day[field] || []).forEach(item => { if (item.publicId) media.push({ category, page: "work", publicId: item.publicId, secureUrl: item.secureUrl || item.url, encrypted: item.encrypted === true }); });
  }
  days.splice(index, 1);
  workAISetProgressScope(task, scope, days);
  workAIRefreshTaskStatus(task);
  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);
    let failed = 0;
    for (const item of media) { try { await deleteMedia(item); } catch { failed++; } }
    return { ok: true, message: failed ? `Đã xóa ngày ${date}, nhưng còn ${failed} tệp chưa xóa được.` : `Đã xóa ngày ${date} trong ${scope.subtask ? `mục nhỏ “${scope.subtask.title}”` : `mục lớn “${task.title}”`}.`, task: workAIFormatTask(task), subtask: scope.subtask ? { id: scope.subtask.id, title: scope.subtask.title } : null, date };
  } catch (error) {
    console.error("[Smartbook Work AI] Delete day failed:", error);
    return { ok: false, message: error?.message || "Không thể xóa ngày." };
  }
}

async function workAICreateSubtask(args = {}) {
  await workAIWaitReady();
  const found = workAIResolveTask(args);
  if (found.ambiguous) return { ok: false, ambiguous: true, message: "Có nhiều dự án phù hợp. Bạn chọn mục lớn nhé.", choices: found.choices };
  if (!found.task) return { ok: false, message: found.error };

  const requestedTitles = Array.isArray(args.titles)
    ? args.titles.map(value => String(value || "").trim()).filter(Boolean).slice(0, 30)
    : [String(args.title || args.subtaskTitle || "").trim()].filter(Boolean);
  if (!requestedTitles.length) return { ok: false, message: "Bạn cho mình tên công việc cần tạo nhé." };

  const task = JSON.parse(JSON.stringify(found.task));
  task.subtasks = Array.isArray(task.subtasks) ? task.subtasks : [];
  const created = [];
  const duplicates = [];
  for (const title of requestedTitles) {
    const duplicate = task.subtasks.find(x => String(x.title || "").trim().toLocaleLowerCase("vi") === title.toLocaleLowerCase("vi"));
    if (duplicate) { duplicates.push(duplicate.title); continue; }
    const subtask = { id: workMakeId(), title, status: "pending", days: [], createdAt: Date.now(), updatedAt: Date.now() };
    task.subtasks.push(subtask);
    created.push({ id: subtask.id, title: subtask.title });
  }
  if (!created.length) return { ok: false, message: `Các công việc ${duplicates.map(x => `“${x}”`).join(", ")} đã tồn tại trong dự án “${task.title}”.`, task: workAIFormatTask(task) };
  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);
    const message = `Đã tạo ${created.length} công việc trong dự án “${task.title}”${duplicates.length ? `. Bỏ qua mục đã tồn tại: ${duplicates.join(", ")}` : ""}.`;
    return { ok: true, message, task: workAIFormatTask(task), subtask: created.length === 1 ? created[0] : null, subtasks: created };
  } catch (error) { return { ok: false, message: error?.message || "Không thể tạo công việc." }; }
}

async function workAIUpdateSubtask(args = {}) {
  await workAIWaitReady();
  const found = workAIResolveTask(args);
  if (found.ambiguous) return { ok: false, ambiguous: true, message: "Có nhiều dự án phù hợp. Bạn chọn dự án nhé.", choices: found.choices };
  if (!found.task) return { ok: false, message: found.error };
  const task = JSON.parse(JSON.stringify(found.task));
  const scope = workAIResolveSubtask(task, args);
  if (scope.error || !scope.subtask) return { ok: false, ambiguous: scope.ambiguous, choices: scope.choices, message: scope.error || "Bạn cho biết công việc cần sửa nhé." };
  const title = String(args.title || args.newTitle || "").trim();
  if (!title) return { ok: false, message: "Bạn cung cấp tên mới của công việc nhé." };
  scope.subtask.title = title;
  scope.subtask.updatedAt = Date.now();
  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);
    return { ok: true, message: `Đã đổi tên công việc thành “${title}”.`, task: workAIFormatTask(task), subtask: { id: scope.subtask.id, title: scope.subtask.title } };
  } catch (error) { return { ok: false, message: error?.message || "Không thể sửa công việc." }; }
}

async function workAIDeleteSubtask(args = {}) {
  await workAIWaitReady();
  const found = workAIResolveTask(args);
  if (found.ambiguous) return { ok: false, ambiguous: true, message: "Có nhiều dự án phù hợp. Bạn chọn dự án nhé.", choices: found.choices };
  if (!found.task) return { ok: false, message: found.error };
  const task = JSON.parse(JSON.stringify(found.task));
  const scope = workAIResolveSubtask(task, args);
  if (scope.error || !scope.subtask) return { ok: false, ambiguous: scope.ambiguous, choices: scope.choices, message: scope.error || "Không tìm thấy công việc cần xóa." };
  const removed = scope.subtask;
  const media = [];
  for (const day of removed.days || []) {
    for (const [field, category] of [["images", "image"], ["videos", "video"], ["files", "file"]]) {
      (day[field] || []).forEach(item => { if (item.publicId) media.push({ category, page: "work", publicId: item.publicId, secureUrl: item.secureUrl || item.url, encrypted: item.encrypted === true }); });
    }
  }
  task.subtasks = task.subtasks.filter(x => x.id !== removed.id);
  workAIRefreshTaskStatus(task);
  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);
    let failed = 0;
    for (const item of media) { try { await deleteMedia(item); } catch { failed++; } }
    return { ok: true, message: failed ? `Đã xóa mục nhỏ “${removed.title}”, còn ${failed} tệp chưa xóa được.` : `Đã xóa mục nhỏ “${removed.title}” trong dự án “${task.title}”.`, task: workAIFormatTask(task) };
  } catch (error) { return { ok: false, message: error?.message || "Không thể xóa công việc." }; }
}

async function workAIComplete(args = {}) {
  await workAIWaitReady();

  const found = workAIResolveTask(args);

  if (found.ambiguous) {
    return {
      ok: false,
      ambiguous: true,
      message: "Có nhiều công việc phù hợp. bạn chọn một công việc nhé.",
      choices: found.choices
    };
  }

  if (!found.task) {
    return { ok: false, message: found.error };
  }

  const task = JSON.parse(JSON.stringify(found.task));

  task.days = (task.days || []).map(day => {
    const items = workAIEnsureProgressItems(day).map(item => ({ ...item, completed: true }));
    return { ...day, items, completed: true };
  });
  task.subtasks = (task.subtasks || []).map(subtask => ({
    ...subtask,
    status: "completed",
    days: (subtask.days || []).map(day => {
      const items = workAIEnsureProgressItems(day).map(item => ({ ...item, completed: true }));
      return { ...day, items, completed: true };
    })
  }));
  task.status = "completed";

  try {
    await workAISaveTaskObject(task, auth.currentUser.uid);

    return {
      ok: true,
      message: `Đã đánh dấu “${task.title}” hoàn thành.`,
      task: workAIFormatTask(task)
    };

  } catch (error) {
    console.error("[Smartbook Work AI] Complete failed:", error);

    return {
      ok: false,
      message: error?.message || "Không thể hoàn thành công việc."
    };
  }
}

async function workAIDelete(args = {}) {
  await workAIWaitReady();

  const found = workAIResolveTask(args);

  if (found.ambiguous) {
    return {
      ok: false,
      ambiguous: true,
      message: "Có nhiều công việc phù hợp. Bạn chọn một công việc nhé.",
      choices: found.choices
    };
  }

  if (!found.task) {
    return { ok: false, message: found.error };
  }

  const deleted = await workDeleteTask(found.task.id, true);

  if (deleted === null) {
    return {
      ok: false,
      cancelled: true,
      message: "Đã hủy thao tác xóa công việc."
    };
  }

  if (deleted !== true) {
    return {
      ok: false,
      message: "Không thể xóa công việc. Bạn kiểm tra Vault và kết nối rồi thử lại."
    };
  }

  return {
    ok: true,
    message: `Đã xóa công việc “${found.task.title}” và xử lý các tệp đính kèm.`
  };
}

async function workAIPreview(action, args = {}) {
  await workAIWaitReady();
  if (["work_delete", "work_delete_subtask", "work_remove_progress_item", "work_delete_progress"].includes(action)) {
    const found = workAIResolveTask(args);
    if (found.ambiguous) return { ok: false, ambiguous: true, message: "Có nhiều dự án phù hợp. Bạn chọn đúng mục trước khi xác nhận nhé.", choices: found.choices };
    if (!found.task) return { ok: false, message: found.error };

    if (action === "work_delete") {
      return { ok: true, args: { ...args, taskId: found.task.id, query: found.task.title }, task: workAIFormatTask(found.task) };
    }

    const scope = workAIResolveSubtask(found.task, args);
    if (scope.error || !scope.subtask) return { ok: false, ambiguous: scope.ambiguous, choices: scope.choices, message: scope.error || "Không tìm thấy mục nhỏ." };
    const baseArgs = { ...args, taskId: found.task.id, query: found.task.title, subtaskId: scope.subtask.id, subtaskTitle: scope.subtask.title };

    if (action === "work_delete_subtask") {
      return { ok: true, args: baseArgs, task: workAIFormatTask(found.task), subtask: { id: scope.subtask.id, title: scope.subtask.title }, message: `Em sẽ xóa mục nhỏ “${scope.subtask.title}” và toàn bộ ngày, đầu việc bên trong.` };
    }

    const days = scope.subtask.days || [];
    if (action === "work_delete_progress") {
      if (!args.date) return { ok: false, message: `Anh cho em ngày cần xóa trong công việc “${scope.subtask.title}” nhé.` };
      const matches = days.filter(day => day.date === args.date);
      if (matches.length !== 1) return { ok: false, message: matches.length ? `Có nhiều tiến trình ngày ${args.date}. Anh cần xác định rõ hơn.` : `Không tìm thấy ngày ${args.date} trong công việc “${scope.subtask.title}”.` };
      return { ok: true, args: baseArgs, task: workAIFormatTask(found.task), subtask: { id: scope.subtask.id, title: scope.subtask.title }, day: { date: matches[0].date }, message: `Mình sẽ xóa ngày ${matches[0].date} và các đầu việc trong ngày đó.` };
    }

    const query = workAINormalizeProgressText(args.itemText || "");
    const itemId = String(args.itemId || "").trim();
    const itemNumber = Number.isInteger(args.itemNumber) && args.itemNumber > 0 ? args.itemNumber : 0;
    if (!query && !itemId && !itemNumber) return { ok: false, message: "Bạn cho biết số thứ tự hoặc nội dung đầu việc cần xóa nhé." };
    let dayEntries = days.map((day, dayIndex) => ({ day, dayIndex }));
    if (args.date) dayEntries = dayEntries.filter(entry => entry.day.date === args.date);
    const candidates = [];
    for (const entry of dayEntries) {
      const items = workAIEnsureProgressItems(entry.day);
      let matches = [];
      if (itemId && !query) matches = items.filter(item => item.id === itemId);
      else if (query) matches = items.filter(item => workAIRemovalTextMatches(item.text, query));
      else if (itemNumber) matches = items[itemNumber - 1] ? [items[itemNumber - 1]] : [];
      matches.forEach(item => candidates.push({ ...entry, item }));
    }
    if (!candidates.length) return { ok: false, message: "Không tìm thấy đầu việc cần xóa trong công việc đã chọn." };
    if (candidates.length > 1) {
      return {
        ok: false,
        ambiguous: true,
        message: "Có nhiều đầu việc phù hợp. Bạn chọn đúng dòng cần xóa nhé.",
        choices: candidates.map(entry => ({
          id: entry.item.id,
          taskId: found.task.id,
          title: entry.item.text,
          excerpt: `${found.task.title} · ${scope.subtask.title} · ${entry.day.date}`,
          subtaskId: scope.subtask.id,
          subtaskTitle: scope.subtask.title,
          date: entry.day.date,
          itemId: entry.item.id,
          itemText: entry.item.text
        }))
      };
    }
    const match = candidates[0];
    return {
      ok: true,
      args: { ...baseArgs, date: match.day.date, itemId: match.item.id, itemText: match.item.text },
      task: workAIFormatTask(found.task),
      subtask: { id: scope.subtask.id, title: scope.subtask.title },
      day: { date: match.day.date },
      item: { id: match.item.id, text: match.item.text },
      message: `Mình sẽ xóa riêng đầu việc “${match.item.text}” trong công việc “${scope.subtask.title}”, ngày ${match.day.date}.`
    };
  }
  return { ok: true, args };
}

function createWorkAIAdapter() {
  return {
    getContext() {
      const project = workTasks.find(item => item.id === workActiveProjectId);
      const subtask = project?.subtasks?.find(item => item.id === workActiveSubtaskId);
      return project ? { taskId: project.id, title: project.title || "", subtaskId: subtask?.id || "", subtaskTitle: subtask?.title || "", date: window.smartbookWorkActiveDate || "" } : null;
    },
    setContext(context = {}) {
      const project = workTasks.find(item => item.id === context.taskId);
      if (!project) return false;
      const subtask = project.subtasks?.find(item => item.id === context.subtaskId || (context.subtaskTitle && item.title === context.subtaskTitle));
      if (context.subtaskId && !subtask) return false;
      const requestedDate = String(context.date || "").trim();
      const dateExists = !!(subtask && requestedDate && (subtask.days || []).some(day => day.date === requestedDate));
      workActiveProjectId = project.id;
      workActiveSubtaskId = subtask?.id || "";
      // Ngày hiện hành độc lập với mục nhỏ; chỉ giữ ngày nếu ngày đó thực sự thuộc mục nhỏ đã chọn.
      window.smartbookWorkActiveDate = dateExists ? requestedDate : "";
      workRenderTopics(); workRenderTasks();
      return true;
    },
    get ready() {
      return workAIWaitReady();
    },

    preview(action, args = {}) {
      return workAIPreview(action, args);
    },

    async execute(action, args = {}) {
      await workAIWaitReady();

      switch (action) {
        case "work_search":
          return workAISearch(args);

        case "work_read":
          return workAIRead(args);

        case "work_create":
          return workAICreate(args);

        case "work_update":
          return workAIUpdate(args);

        case "work_create_subtask":
          return workAICreateSubtask(args);

        case "work_update_subtask":
          return workAIUpdateSubtask(args);

        case "work_delete_subtask":
          return workAIDeleteSubtask(args);

        case "work_add_progress":
          return workAIAddProgress(args);

	case "work_add_progress_days":
          return workAIAddProgressDays(args);

        case "work_update_progress":
          return workAIUpdateProgress(args);

        case "work_update_progress_item":
          return workAIUpdateProgressItem(args);

	case "work_remove_progress_item":
  	return workAIRemoveProgressItem(args);

	case "work_delete_progress":
  	return workAIDeleteProgress(args);

        case "work_complete":
          return workAIComplete(args);

        case "work_delete":
          return workAIDelete(args);

        default:
          return {
            ok: false,
            message: "Work chưa hỗ trợ thao tác AI này."
          };
      }
    }
  };
}


function workBindEvents() {
  workAbortController = new AbortController();
  const signal = workAbortController.signal;
  const page = document.querySelector(".work-page");
  const modal = document.querySelector("#work-modal");

  document.querySelector("#work-create-btn").addEventListener("click", () => workOpenModal(), { signal });
  document.querySelector("#work-add-topic-btn").addEventListener("click", () => workOpenModal(), { signal });
  document.querySelector("#work-main-add-btn").addEventListener("click", () => {
    if (workActiveProjectId === "all") return workOpenModal();
    if (workActiveSubtaskId) return workOpenSubtaskModal(workActiveProjectId, workActiveSubtaskId, !window.smartbookWorkActiveDate);
    return workOpenSubtaskModal(workActiveProjectId);
  }, { signal });
  document.querySelector("#work-empty-create-btn")?.addEventListener("click", () => workOpenModal(), { signal });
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
    const projectSelect = event.target.closest("[data-project-select]");
    if (projectSelect) {
      workActiveProjectId = projectSelect.dataset.projectSelect || "all";
      workActiveSubtaskId = "";
      window.smartbookWorkActiveDate = "";
      workRenderTopics(); workRenderTasks();
      return;
    }

    const subtaskSelect = event.target.closest("[data-subtask-select]");
    if (subtaskSelect) {
      workActiveProjectId = subtaskSelect.dataset.projectId || "all";
      workActiveSubtaskId = subtaskSelect.dataset.subtaskSelect || "";
      window.smartbookWorkActiveDate = "";
      workRenderTopics(); workRenderTasks();
      return;
    }

    const previewProject = event.target.closest("[data-preview-project]");
    if (previewProject) {
      const id = previewProject.dataset.previewProject;
      if (workPreviewProjectIds.has(id)) workPreviewProjectIds.delete(id); else workPreviewProjectIds.add(id);
      workRenderTasks();
      return;
    }

    const previewSubtask = event.target.closest("[data-preview-subtask]");
    if (previewSubtask) {
      const id = previewSubtask.dataset.previewSubtask;
      if (workPreviewSubtaskIds.has(id)) workPreviewSubtaskIds.delete(id); else workPreviewSubtaskIds.add(id);
      workRenderTasks();
      return;
    }

    const exportProjectPdf = event.target.closest("[data-export-project-pdf]");
    if (exportProjectPdf) { workExportProjectPdf(exportProjectPdf.dataset.exportProjectPdf); return; }

    const addSubtask = event.target.closest("[data-add-subtask]");
    if (addSubtask) { workOpenSubtaskModal(addSubtask.dataset.addSubtask); return; }

    const editSubtask = event.target.closest("[data-edit-subtask]");
    if (editSubtask) { workOpenSubtaskModal(editSubtask.dataset.taskId, editSubtask.dataset.subtaskId); return; }

    const addSubtaskDay = event.target.closest("[data-add-subtask-day]");
    if (addSubtaskDay) {
      window.smartbookWorkActiveDate = "";
      workOpenSubtaskModal(addSubtaskDay.dataset.taskId, addSubtaskDay.dataset.subtaskId, true);
      return;
    }

    const deleteSubtask = event.target.closest("[data-delete-subtask]");
    if (deleteSubtask) { workDeleteSubtask(deleteSubtask.dataset.taskId, deleteSubtask.dataset.subtaskId); return; }

    const deleteSubtaskDay = event.target.closest("[data-delete-subtask-day]");
    if (deleteSubtaskDay) { workDeleteSubtaskDay(deleteSubtaskDay.dataset.taskId, deleteSubtaskDay.dataset.subtaskId, Number(deleteSubtaskDay.dataset.dayIndex)); return; }

    const selectDay = event.target.closest("[data-select-work-day]");
    if (selectDay) {
      workActiveProjectId = selectDay.dataset.taskId || workActiveProjectId;
      workActiveSubtaskId = selectDay.dataset.subtaskId || workActiveSubtaskId;
      window.smartbookWorkActiveDate = selectDay.dataset.date || "";
      workRenderTopics();
      workRenderTasks();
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

    const dayEditor = editorCheckbox.closest(".work-day-editor");
    if (dayEditor) {
      let items = [];
      try { items = JSON.parse(dayEditor.dataset.progressItems || "[]"); } catch {}
      if (items.length) {
        dayEditor.dataset.progressItems = JSON.stringify(
          items.map(item => ({ ...item, completed: editorCheckbox.checked }))
        );
      }
    }
    return;
  }

  // Tick hoàn thành từng đầu việc độc lập.
  const itemCheckbox = event.target.closest("[data-complete-item]");
  if (itemCheckbox) {
    const task = workTasks.find(item => item.id === itemCheckbox.dataset.taskId);
    const dayIndex = Number(itemCheckbox.dataset.dayIndex);
    const subtask = itemCheckbox.dataset.subtaskId
      ? task?.subtasks?.find(item => item.id === itemCheckbox.dataset.subtaskId)
      : null;
    const day = subtask ? subtask.days?.[dayIndex] : task?.days?.[dayIndex];
    if (!task || !day) return;

    const items = workAIEnsureProgressItems(day);
    const item = items.find(entry => entry.id === itemCheckbox.dataset.itemId);
    if (!item) return;
    item.completed = itemCheckbox.checked;
    day.completed = items.length > 0 && items.every(entry => entry.completed);
    workAIRefreshTaskStatus(task);
    task.updatedAt = Date.now();

    const dayElement = itemCheckbox.closest(".work-task-day");
    const dayCheckbox = dayElement?.querySelector("[data-complete-day]");
    if (dayCheckbox) dayCheckbox.checked = day.completed;
    dayElement?.classList.toggle("completed", day.completed);
    const dayLabel = dayElement?.querySelector(".work-day-completion-label");
    if (dayLabel) dayLabel.textContent = day.completed ? "Đã hoàn thành" : "Chưa hoàn thành";
    const itemLabel = itemCheckbox.closest(".work-day-progress-item")?.querySelector("span");
    if (itemLabel) {
      itemLabel.style.textDecoration = item.completed ? "line-through" : "none";
      itemLabel.style.opacity = item.completed ? ".65" : "1";
    }
    workRenderStatistics();
    const taskCard = Array.from(document.querySelectorAll("[data-task-card]"))
      .find(card => card.dataset.taskCard === task.id);
    const statusBadge = taskCard?.querySelector(".work-status");
    if (statusBadge) {
      statusBadge.className = `work-status ${task.status}`;
      statusBadge.textContent = workStatusLabels[task.status] || workStatusLabels.pending;
    }

    workPersistTask(task).catch(error => {
      console.error("[Smartbook Work] Không thể lưu trạng thái đầu việc:", error);
      workShowMessage("Không thể lưu trạng thái đầu việc. Vui lòng thử lại.");
    });
    return;
  }

  // Xử lý checkbox hoàn thành ngoài timeline.
  const checkbox = event.target.closest("[data-complete-day]");
  if (!checkbox) return;

  const taskId = checkbox.dataset.taskId;
  const dayIndex = Number(checkbox.dataset.dayIndex);

  const task = workTasks.find(item => item.id === taskId);
  const subtask = checkbox.dataset.subtaskId
    ? task?.subtasks?.find(item => item.id === checkbox.dataset.subtaskId)
    : null;
  const targetDays = subtask ? subtask.days : task?.days;
  if (!task || !targetDays?.[dayIndex]) return;

  const dayItems = workAIEnsureProgressItems(targetDays[dayIndex]);
  if (dayItems.length) targetDays[dayIndex].items = dayItems.map(item => ({ ...item, completed: checkbox.checked }));
  targetDays[dayIndex].completed = checkbox.checked;

  // Cập nhật giao diện ngay tại chỗ, không render lại timeline
  const dayElement = checkbox.closest(".work-task-day");
  if (dayElement) {
    dayElement.classList.toggle("completed", checkbox.checked);

    const label = dayElement.querySelector(".work-day-completion-label");
    if (label) {
      label.textContent = checkbox.checked ? "Đã hoàn thành" : "Chưa hoàn thành";
    }

    dayElement.querySelectorAll("[data-complete-item]").forEach(itemControl => {
      itemControl.checked = checkbox.checked;
      const itemText = itemControl.closest(".work-day-progress-item")?.querySelector("span");
      if (itemText) {
        itemText.style.textDecoration = checkbox.checked ? "line-through" : "none";
        itemText.style.opacity = checkbox.checked ? ".65" : "1";
      }
    });
  }

  // Cập nhật trạng thái tổng thể của công việc
  workAIRefreshTaskStatus(task);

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

// Chuẩn hóa dữ liệu cũ: các ngày từng nằm trực tiếp dưới mục lớn
// được giữ nguyên và chuyển vào một mục nhỏ hệ thống có ID ổn định.
function workNormalizeTaskHierarchy(taskId, privateData = {}) {
  const days = workRtdbToArray(privateData.days);
  const subtasks = workRtdbToArray(privateData.subtasks).map(subtask => ({
    ...subtask,
    days: workRtdbToArray(subtask.days)
  }));

  if (days.length) {
    const legacyId = `legacy_${taskId}`;
    let legacySubtask = subtasks.find(item => item.id === legacyId);
    if (!legacySubtask) {
      legacySubtask = {
        id: legacyId,
        title: "Tiến trình chưa phân loại",
        status: "progress",
        days: []
      };
      subtasks.unshift(legacySubtask);
    }
    const existingDayIds = new Set((legacySubtask.days || []).map(day => day.id).filter(Boolean));
    const missingDays = days.filter(day => !day.id || !existingDayIds.has(day.id));
    legacySubtask.days = [...(legacySubtask.days || []), ...missingDays];
  }

  return { ...privateData, days: [], subtasks };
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
  workAIDataLoadedUid = null;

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
          ...workNormalizeTaskHierarchy(raw.id, privateData)
        };

      } else {
        // Dữ liệu cũ chưa mã hóa.
        task = {
          ...raw,
          ...workNormalizeTaskHierarchy(raw.id, raw)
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
    workAIDataLoadedUid = uid;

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
      const normalizedTask = workTasks.find(item => item.id === oldTask.id) || oldTask;

      const content = await workEncryptRecord(
        {
          title: normalizedTask.title || "",
          topicId: normalizedTask.topicId || "",
          status: normalizedTask.status || "pending",
          days: normalizedTask.days || [],
          subtasks: normalizedTask.subtasks || []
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
    workAIDataLoadedUid = null;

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
      workAIDataLoadedUid = null;

      workTasks = [];
      workTopics = [];
      workActiveProjectId = "all";
      workActiveSubtaskId = "";
      window.smartbookWorkActiveDate = "";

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
  (
    access?.role === "admin" ||
    access?.permissions?.work === true
  );

          workAccessGranted = canUseWork;

          if (!canUseWork) {
            workAIDataLoadedUid = null;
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
                      <h3>Vault bảo mật đang khóa</h3>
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
  workActiveProjectId = "all";
  workActiveSubtaskId = "";
  window.smartbookWorkActiveDate = "";
  workEditingId = null;

  workAccessGranted = false;
  workTaskSaveQueues.clear();
  workAIDataLoadedUid = null;
  workAIAdapterRef = createWorkAIAdapter();
  window.smartbookWorkAI = workAIAdapterRef;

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
          <h3>Vault bảo mật đang khóa</h3>
          <p>Mở Vault để xem dữ liệu công việc.</p>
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
  workAIDataLoadedUid = null;

if (window.smartbookWorkAI === workAIAdapterRef) {
  delete window.smartbookWorkAI;
}

workAIAdapterRef = null;

  workRealtimeGeneration++;

  workAbortController?.abort();
  workAbortController = null;

  workCloseModal();

  workRevokeObjectUrls();
  workRevokeMediaObjectUrls();

  workTasks = [];
  workTopics = [];

  workActiveTopic = "all";
  workActiveProjectId = "all";
  workActiveSubtaskId = "";
  window.smartbookWorkActiveDate = "";
  workEditingId = null;

  workTaskSaveQueues.clear();
}


// WORK PDF VIEWER: mở PDF ngay trong Work để luôn có nút quay lại.
(function initWorkPdfViewer() {
  if (window.__smartbookWorkPdfViewerReady) return;
  window.__smartbookWorkPdfViewerReady = true;
  document.addEventListener("click", event => {
    const link = event.target.closest("[data-work-pdf-preview]");
    if (link) {
      event.preventDefault();
      const modal = document.getElementById("work-pdf-viewer");
      const frame = document.getElementById("work-pdf-frame");
      const title = document.getElementById("work-pdf-title");
      if (!modal || !frame) return;
      title.textContent = link.dataset.workPdfName || "Xem tài liệu PDF";
      frame.src = link.dataset.workPdfPreview || link.href;
      modal.classList.add("show");
      modal.setAttribute("aria-hidden", "false");
      document.body.classList.add("work-pdf-open");
      return;
    }
    if (event.target.closest("[data-work-pdf-close]")) {
      const modal = document.getElementById("work-pdf-viewer");
      const frame = document.getElementById("work-pdf-frame");
      if (frame) frame.src = "about:blank";
      modal?.classList.remove("show");
      modal?.setAttribute("aria-hidden", "true");
      document.body.classList.remove("work-pdf-open");
    }
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape") document.querySelector("[data-work-pdf-close]")?.click();
  });
})();
