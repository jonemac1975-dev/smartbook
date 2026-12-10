const OPENROUTER_ADMIN_API =
  "https://smartbook-api.truongthanh10101971.workers.dev";

const OPENROUTER_ENDPOINT = "/ai-today/admin/openrouter";

let openrouterInitialized = false;
let openrouterAbortController = null;
let openrouterEvents = [];
let openrouterElements = {};

function openrouterGetElement(id) {
  return document.getElementById(id);
}

function openrouterBind(element, event, handler) {
  if (!element) return;
  element.addEventListener(event, handler);
  openrouterEvents.push({ element, event, handler });
}

async function openrouterGetToken() {
  const user = window.smartbookAuth?.currentUser;

  if (!user) {
    throw new Error("Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.");
  }

  return user.getIdToken(true);
}

async function openrouterRequest(method = "GET", body = null) {
  const token = await openrouterGetToken();

  const response = await fetch(
    `${OPENROUTER_ADMIN_API}${OPENROUTER_ENDPOINT}`,
    {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(body ? { "Content-Type": "application/json" } : {})
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
      signal: openrouterAbortController?.signal,
      cache: "no-store"
    }
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok || data.success === false) {
    throw new Error(
      data.message ||
      data.error ||
      `Yêu cầu thất bại (HTTP ${response.status}).`
    );
  }

  return data;
}

function openrouterShowMessage(message, type = "info") {
  const box = openrouterElements.message;
  if (!box) return;

  box.textContent = message;
  box.hidden = false;
  box.className = `openrouter-message is-${type}`;
}

function openrouterHideMessage() {
  if (openrouterElements.message) {
    openrouterElements.message.hidden = true;
  }
}

function openrouterFormatMoney(value) {
  if (value === null || value === undefined || value === "") return "Không giới hạn / chưa có dữ liệu";
  const number = Number(value);
  if (!Number.isFinite(number)) return "—";
  return new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: "USD",
    maximumFractionDigits: 4
  }).format(number);
}

function openrouterFormatDate(value) {
  if (!value) return "Chưa xác minh";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);

  return new Intl.DateTimeFormat("vi-VN", {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(date);
}

function openrouterSetStatus(text, type) {
  const element = openrouterElements.status;
  if (!element) return;

  element.textContent = text;
  element.className = `openrouter-status is-${type}`;
}

function openrouterRender(data) {
  if (!data) return;

  openrouterElements.provider.textContent = data.provider || "OpenRouter";
  openrouterElements.keyHint.textContent = data.configured
    ? (data.keyHint || "Đã cấu hình")
    : "Chưa cấu hình";

  openrouterElements.tier.textContent = data.configured
    ? (data.isFreeTier ? "Free" : "Có phí / tiêu chuẩn")
    : "—";

  openrouterElements.limit.textContent = data.configured
    ? openrouterFormatMoney(data.limit)
    : "—";

  openrouterElements.usage.textContent = data.configured
    ? openrouterFormatMoney(data.usage)
    : "—";

  openrouterElements.remaining.textContent = data.configured
    ? openrouterFormatMoney(data.limitRemaining)
    : "—";

  openrouterElements.validatedAt.textContent =
    openrouterFormatDate(data.validatedAt || data.checkedAt);

  if (data.configured) {
    openrouterSetStatus(
      data.status === "active" ? "Đang hoạt động" : "Đã cấu hình",
      data.status === "active" ? "success" : "warning"
    );
  } else {
    openrouterSetStatus("Chưa cấu hình", "warning");
  }
}

async function openrouterLoadStatus(showMessage = false) {
  openrouterSetStatus("Đang tải...", "loading");

  try {
    const data = await openrouterRequest("GET");
    openrouterRender(data);

    if (showMessage) {
      openrouterShowMessage(
        data.configured
          ? "Đã tải trạng thái OpenRouter API Key."
          : "Chưa có OpenRouter API Key. Anh có thể nhập Key mới ở khung bên phải.",
        "info"
      );
    }

    return data;
  } catch (error) {
    if (error.name === "AbortError") return;

    openrouterSetStatus("Không kiểm tra được", "error");
    openrouterShowMessage(error.message, "error");
    throw error;
  }
}

async function openrouterSaveKey() {
  const apiKey = (openrouterElements.input.value || "").trim();

  if (!apiKey) {
    openrouterShowMessage("Anh vui lòng nhập OpenRouter API Key mới.", "error");
    openrouterElements.input.focus();
    return;
  }

  if (apiKey.length < 20 || /\s/.test(apiKey)) {
    openrouterShowMessage("API Key không đúng định dạng. Vui lòng kiểm tra lại.", "error");
    openrouterElements.input.focus();
    return;
  }

  const button = openrouterElements.saveButton;
  button.disabled = true;
  button.textContent = "Đang xác minh và cập nhật...";

  try {
    const data = await openrouterRequest("POST", { apiKey });

    // Không giữ Key trong input sau khi lưu thành công.
    openrouterElements.input.value = "";
    openrouterElements.input.type = "password";
    openrouterElements.toggleKey.textContent = "Hiện";

    openrouterRender({
      ...data,
      configured: true,
      status: "active",
      validatedAt: data.updatedAt
    });

    openrouterShowMessage(
      data.message || "Đã xác minh và cập nhật OpenRouter API Key.",
      "success"
    );

  } catch (error) {
    if (error.name !== "AbortError") {
      openrouterShowMessage(error.message, "error");
    }
  } finally {
    button.disabled = false;
    button.textContent = "Xác minh và cập nhật Key";
  }
}

async function openrouterCheckSavedKey() {
  const button = openrouterElements.checkButton;
  button.disabled = true;
  button.textContent = "Đang kiểm tra...";

  try {
    const data = await openrouterRequest("PUT");
    openrouterRender({
      ...data,
      configured: true,
      status: "active",
      validatedAt: data.checkedAt
    });

    openrouterShowMessage(
      data.message || "OpenRouter API Key đang hoạt động.",
      "success"
    );
  } catch (error) {
    if (error.name !== "AbortError") {
      openrouterShowMessage(error.message, "error");
    }
  } finally {
    button.disabled = false;
    button.textContent = "Kiểm tra Key đang lưu";
  }
}

function openrouterBindEvents() {
  openrouterBind(
    openrouterElements.saveButton,
    "click",
    openrouterSaveKey
  );

  openrouterBind(
    openrouterElements.checkButton,
    "click",
    openrouterCheckSavedKey
  );

  openrouterBind(
    openrouterElements.toggleKey,
    "click",
    () => {
      const input = openrouterElements.input;
      const visible = input.type === "password";
      input.type = visible ? "text" : "password";
      openrouterElements.toggleKey.textContent = visible ? "Ẩn" : "Hiện";
    }
  );

  openrouterBind(
    openrouterElements.input,
    "keydown",
    event => {
      if (event.key === "Enter") {
        event.preventDefault();
        openrouterSaveKey();
      }
    }
  );
}

export async function initPage() {
  if (openrouterInitialized) return;

  openrouterInitialized = true;
  openrouterAbortController = new AbortController();

  openrouterElements = {
    message: openrouterGetElement("openrouter-message"),
    status: openrouterGetElement("openrouter-status"),
    provider: openrouterGetElement("openrouter-provider"),
    keyHint: openrouterGetElement("openrouter-key-hint"),
    tier: openrouterGetElement("openrouter-tier"),
    limit: openrouterGetElement("openrouter-limit"),
    usage: openrouterGetElement("openrouter-usage"),
    remaining: openrouterGetElement("openrouter-remaining"),
    validatedAt: openrouterGetElement("openrouter-validated-at"),
    input: openrouterGetElement("openrouter-api-key"),
    toggleKey: openrouterGetElement("openrouter-toggle-key"),
    saveButton: openrouterGetElement("openrouter-save-btn"),
    checkButton: openrouterGetElement("openrouter-check-btn")
  };

  openrouterBindEvents();

  try {
    await openrouterLoadStatus(true);
  } catch {
    // Thông báo lỗi đã được hiển thị trong giao diện.
  }
}

export function destroyPage() {
  openrouterEvents.forEach(({ element, event, handler }) => {
    element.removeEventListener(event, handler);
  });

  openrouterEvents = [];
  openrouterAbortController?.abort();
  openrouterAbortController = null;
  openrouterElements = {};
  openrouterInitialized = false;
}
