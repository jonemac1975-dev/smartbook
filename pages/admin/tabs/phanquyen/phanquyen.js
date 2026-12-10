
const PERMISSION_API = "https://smartbook-api.truongthanh10101971.workers.dev";

const PAGE_PERMISSIONS = [
  "home",
  "toc",
  "chat",
  "calendar",
  "note",
  "work",
  "person",
  "health",
  "map",
  "infor"
];

const ROOT_ADMIN_UID = "RNDw6EjxJWWruUSWYspzO4AVRG62";

let permissionUsers = [];
let permissionSelectedUser = null;
let permissionInitialized = false;
let permissionAbortController = null;

let permissionElements = {};
let permissionEvents = [];

function permissionGetElement(id) {
  return document.getElementById(id);
}

function permissionBind(element, event, handler) {
  if (!element) return;

  element.addEventListener(event, handler);
  permissionEvents.push({ element, event, handler });
}

function permissionShowMessage(message, type = "info") {
  const element = permissionElements.message;
  if (!element) return;

  element.textContent = message;
  element.hidden = false;

  const colors = {
    success: {
      background: "#dcfce7",
      color: "#166534"
    },
    error: {
      background: "#fee2e2",
      color: "#991b1b"
    },
    info: {
      background: "#eff6ff",
      color: "#1d4ed8"
    }
  };

  const style = colors[type] || colors.info;

  element.style.background = style.background;
  element.style.color = style.color;
}

function permissionHideMessage() {
  if (permissionElements.message) {
    permissionElements.message.hidden = true;
  }
}

async function permissionGetToken() {
  const currentUser = window.smartbookAuth?.currentUser;

  if (!currentUser) {
    throw new Error("Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.");
  }

  return await currentUser.getIdToken(true);
}

async function permissionApiRequest(path, options = {}) {
  const token = await permissionGetToken();

  const response = await fetch(`${PERMISSION_API}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
      ...options.headers
    },
    signal: permissionAbortController?.signal
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok || data.success === false) {
    throw new Error(data.message || `Lỗi máy chủ HTTP ${response.status}`);
  }

  return data;
}

function permissionGetName(user) {
  return (
    user.displayName ||
    user.name ||
    user.fullName ||
    user.email ||
    "Thành viên"
  );
}

function permissionGetEmail(user) {
  return user.email || "Chưa có email";
}

function permissionGetInitial(user) {
  return permissionGetName(user).trim().charAt(0).toUpperCase() || "U";
}

function permissionGetUserPermissions(user) {
  const permissions = user.permissions;

  if (!permissions || typeof permissions !== "object") {
    return {};
  }

  return permissions;
}

function permissionRenderMemberList() {
  const container = permissionElements.memberList;
  if (!container) return;

  const keyword = (
    permissionElements.search?.value || ""
  ).trim().toLowerCase();

  const filteredUsers = permissionUsers.filter(user => {
    const name = permissionGetName(user).toLowerCase();
    const email = permissionGetEmail(user).toLowerCase();

    return name.includes(keyword) || email.includes(keyword);
  });

  if (!filteredUsers.length) {
    container.innerHTML = `
      <div class="permission-empty">
        Không tìm thấy thành viên phù hợp.
      </div>
    `;
    return;
  }

  container.innerHTML = filteredUsers.map(user => {
    const active = permissionSelectedUser?.uid === user.uid;

    return `
      <button
        type="button"
        class="permission-member-item ${active ? "active" : ""}"
        data-permission-user-id="${user.uid}"
      >
        <span class="permission-member-avatar">
          ${permissionGetInitial(user)}
        </span>

        <span class="permission-member-info">
          <strong>${permissionEscapeHTML(permissionGetName(user))}</strong>
          <small>${permissionEscapeHTML(permissionGetEmail(user))}</small>
        </span>
      </button>
    `;
  }).join("");
}

function permissionEscapeHTML(value) {
  return String(value).replace(/[&<>"']/g, character => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[character]);
}

function permissionSelectUser(uid) {
  const user = permissionUsers.find(item => item.uid === uid);
  if (!user) return;

  permissionSelectedUser = user;

  permissionElements.emptyState.hidden = true;
  permissionElements.editor.hidden = false;

  permissionElements.selectedName.textContent = permissionGetName(user);
  permissionElements.userName.textContent = permissionGetName(user);
  permissionElements.userEmail.textContent = permissionGetEmail(user);
  permissionElements.userAvatar.textContent = permissionGetInitial(user);

  const permissions = permissionGetUserPermissions(user);

  document.querySelectorAll(
    "#permission-editor [data-permission-key]"
  ).forEach(checkbox => {
    const key = checkbox.dataset.permissionKey;
    checkbox.checked = permissions[key] === true;
  });

  permissionRenderMemberList();
  permissionUpdateSaveState();
  permissionHideMessage();
}

function permissionGetSelectedValues() {
  const result = {};

  PAGE_PERMISSIONS.forEach(key => {
    const checkbox = document.querySelector(
      `#permission-editor [data-permission-key="${key}"]`
    );

    result[key] = Boolean(checkbox?.checked);
  });

  return result;
}

function permissionUpdateSaveState() {
  if (!permissionSelectedUser) return;

  const currentPermissions = permissionGetUserPermissions(
    permissionSelectedUser
  );

  const selectedPermissions = permissionGetSelectedValues();

  const changed = PAGE_PERMISSIONS.some(key => {
    return Boolean(currentPermissions[key]) !== selectedPermissions[key];
  });

  permissionElements.saveButton.disabled = !changed;
}

function permissionSelectAll() {
  document.querySelectorAll(
    "#permission-editor [data-permission-key]"
  ).forEach(checkbox => {
    checkbox.checked = true;
  });

  permissionUpdateSaveState();
}

function permissionClearAll() {
  document.querySelectorAll(
    "#permission-editor [data-permission-key]"
  ).forEach(checkbox => {
    checkbox.checked = false;
  });

  permissionUpdateSaveState();
}

async function permissionLoadUsers() {
  const container = permissionElements.memberList;

  try {
    container.innerHTML = `
      <div class="permission-empty">Đang tải danh sách thành viên...</div>
    `;

    const data = await permissionApiRequest("/admin/users");

    const users = Array.isArray(data.users) ? data.users : [];

    permissionUsers = users.filter(user => {
      return (
        user.uid &&
        user.uid !== ROOT_ADMIN_UID &&
        user.role === "user" &&
        user.status === "approved"
      );
    });

    permissionElements.memberCount.textContent = permissionUsers.length;

    permissionRenderMemberList();

  } catch (error) {
    if (error.name === "AbortError") return;

    console.error("[PHAN QUYEN] Lỗi tải thành viên:", error);

    container.innerHTML = `
      <div class="permission-empty">
        Không thể tải danh sách thành viên.
      </div>
    `;

    permissionShowMessage(error.message, "error");
  }
}

async function permissionSave() {
  if (!permissionSelectedUser) {
    permissionShowMessage("Vui lòng chọn thành viên trước.", "error");
    return;
  }

  const permissions = permissionGetSelectedValues();

  permissionElements.saveButton.disabled = true;
  permissionElements.saveButton.textContent = "Đang lưu...";

  try {
    /*
      API lưu quyền sẽ được bổ sung ở Worker
      sau khi kiểm tra cấu trúc route hiện tại.
    */

    const data = await permissionApiRequest(
      "/admin/users/permissions",
      {
        method: "POST",
        body: JSON.stringify({
          uid: permissionSelectedUser.uid,
          permissions
        })
      }
    );

    permissionSelectedUser.permissions = permissions;

    const userIndex = permissionUsers.findIndex(
      user => user.uid === permissionSelectedUser.uid
    );

    if (userIndex !== -1) {
      permissionUsers[userIndex].permissions = permissions;
    }

    permissionShowMessage(
      data.message || "Đã lưu phân quyền thành công.",
      "success"
    );

    permissionUpdateSaveState();

  } catch (error) {
    console.error("[PHAN QUYEN] Lỗi lưu quyền:", error);
    permissionShowMessage(error.message, "error");

  } finally {
    permissionElements.saveButton.textContent = "Lưu phân quyền";
    permissionUpdateSaveState();
  }
}

function permissionBindEvents() {
  permissionBind(
    permissionElements.search,
    "input",
    permissionRenderMemberList
  );

  permissionBind(
    permissionElements.memberList,
    "click",
    event => {
      const button = event.target.closest("[data-permission-user-id]");
      if (!button) return;

      permissionSelectUser(button.dataset.permissionUserId);
    }
  );

  document.querySelectorAll(
    "#permission-editor [data-permission-key]"
  ).forEach(checkbox => {
    permissionBind(
      checkbox,
      "change",
      permissionUpdateSaveState
    );
  });

  permissionBind(
    permissionElements.selectAll,
    "click",
    permissionSelectAll
  );

  permissionBind(
    permissionElements.clearAll,
    "click",
    permissionClearAll
  );

  permissionBind(
    permissionElements.saveButton,
    "click",
    permissionSave
  );
}

export async function initPage() {
  if (permissionInitialized) return;

  permissionInitialized = true;
  permissionAbortController = new AbortController();

  permissionElements = {
    message: permissionGetElement("permission-message"),
    memberCount: permissionGetElement("permission-member-count"),
    selectedName: permissionGetElement("permission-selected-name"),
    search: permissionGetElement("permission-member-search"),
    memberList: permissionGetElement("permission-member-list"),
    emptyState: permissionGetElement("permission-empty-state"),
    editor: permissionGetElement("permission-editor"),
    userName: permissionGetElement("permission-user-name"),
    userEmail: permissionGetElement("permission-user-email"),
    userAvatar: permissionGetElement("permission-user-avatar"),
    selectAll: permissionGetElement("permission-select-all"),
    clearAll: permissionGetElement("permission-clear-all"),
    saveButton: permissionGetElement("permission-save-btn")
  };

  permissionBindEvents();

  await permissionLoadUsers();
}

export function destroyPage() {
  permissionEvents.forEach(({ element, event, handler }) => {
    element.removeEventListener(event, handler);
  });

  permissionEvents = [];

  permissionAbortController?.abort();
  permissionAbortController = null;

  permissionUsers = [];
  permissionSelectedUser = null;
  permissionElements = {};
  permissionInitialized = false;
}
