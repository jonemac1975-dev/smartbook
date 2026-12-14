
const MEMBER_API = "https://smartbook-api.truongthanh10101971.workers.dev";

const MEMBER_PAGE_SIZE = 10;

let memberUsers = [];
let memberCurrentPage = 1;
let memberServerHasMore = false;
let memberInitialized = false;
let memberLoading = false;

let memberElements = {};
let memberAbortController = null;

// ========================================
// KHỞI TẠO
// ========================================

export async function initPage() {
  if (memberInitialized) return;

  memberInitialized = true;

  memberElements = {
    refresh: document.getElementById("member-refresh-btn"),
    search: document.getElementById("member-search-input"),
    filter: document.getElementById("member-status-filter"),
    tbody: document.getElementById("member-table-body"),
    message: document.getElementById("member-message"),

    statTotal: document.getElementById("member-stat-total"),
    statPending: document.getElementById("member-stat-pending"),
    statApproved: document.getElementById("member-stat-approved"),
    statLocked: document.getElementById("member-stat-locked"),

    paginationInfo: document.getElementById("member-pagination-info"),
    prevPage: document.getElementById("member-prev-page"),
    nextPage: document.getElementById("member-next-page"),

    modal: document.getElementById("member-modal"),
    modalTitle: document.getElementById("member-modal-title"),
    modalBody: document.getElementById("member-modal-body"),
    modalFooter: document.getElementById("member-modal-footer"),
    modalClose: document.getElementById("member-modal-close")
  };

  bindMemberEvents();

  await loadMemberUsers();
}

// ========================================
// LẤY FIREBASE ID TOKEN
// ========================================

async function getMemberToken() {
  const auth = window.smartbookAuth;
  const user = auth?.currentUser;

  if (!user) {
    throw new Error("Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.");
  }

  return await user.getIdToken(true);
}

// ========================================
// GỌI WORKER
// ========================================

async function memberApiRequest(path, options = {}) {
  const token = await getMemberToken();

  const response = await fetch(`${MEMBER_API}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${token}`,
      ...(options.headers || {})
    }
  });

  let data = {};

  try {
    data = await response.json();
  } catch {
    throw new Error("Worker trả về dữ liệu không hợp lệ.");
  }

  if (!response.ok || data.success === false) {
    throw new Error(
      data.message || `Yêu cầu thất bại (HTTP ${response.status}).`
    );
  }

  return data;
}

// ========================================
// TẢI DANH SÁCH THÀNH VIÊN
// ========================================

async function loadMemberUsers() {
  if (memberLoading) return;

  memberLoading = true;

  if (memberAbortController) {
    memberAbortController.abort();
  }

  memberAbortController = new AbortController();

  setMemberLoading(true);
  hideMemberMessage();

  try {
    const data = await memberApiRequest("/admin/users");

    if (!data.success || !Array.isArray(data.users)) {
      throw new Error("Không nhận được danh sách thành viên hợp lệ.");
    }

    // Không đưa tài khoản Admin vào danh sách quản lý thành viên.
    // Root Admin tuyệt đối không bị thao tác từ tab này.
    memberUsers = data.users.filter(user => user.role === "user");

    memberServerHasMore = data.hasMore === true;

    memberCurrentPage = 1;

    renderMemberStats();
    renderMemberTable();

    if (memberServerHasMore) {
      showMemberMessage(
        "Danh sách hiện đã tải tối đa 1.000 hồ sơ. Worker còn dữ liệu ở các trang tiếp theo; ta sẽ bổ sung tải tiếp khi cần.",
        "info"
      );
    }
  } catch (error) {
    console.error("Smartbook member loading error:", error);

    memberUsers = [];
    renderMemberStats();
    renderMemberTable();

    showMemberMessage(error.message || "Không thể tải danh sách thành viên.", "error");
  } finally {
    memberLoading = false;
    setMemberLoading(false);
  }
}

// ========================================
// THỐNG KÊ
// ========================================

function renderMemberStats() {
  const total = memberUsers.length;

  const pending = memberUsers.filter(
    user => getMemberStatus(user) === "pending"
  ).length;

  const approved = memberUsers.filter(
    user => getMemberStatus(user) === "approved"
  ).length;

  const locked = memberUsers.filter(
    user => getMemberStatus(user) === "locked"
  ).length;

  memberElements.statTotal.textContent = total;
  memberElements.statPending.textContent = pending;
  memberElements.statApproved.textContent = approved;
  memberElements.statLocked.textContent = locked;
}

// ========================================
// CHUẨN HÓA TRẠNG THÁI
// ========================================

function getMemberStatus(user) {
  if (user.deleted === true || user.status === "deleted") {
    return "deleted";
  }

  if (
    user.locked === true ||
    user.status === "locked" ||
    user.status === "suspended"
  ) {
    return "locked";
  }

  return user.status || "pending";
}

function getMemberStatusLabel(status) {
  const labels = {
    pending: "Chờ duyệt",
    approved: "Đã duyệt",
    rejected: "Bị từ chối",
    locked: "Đang khóa",
    deleted: "Đã xóa"
  };

  return labels[status] || status;
}

// ========================================
// LỌC VÀ TÌM KIẾM
// ========================================

function getFilteredMemberUsers() {
  const keyword = memberElements.search.value.trim().toLowerCase();
  const status = memberElements.filter.value;

  return memberUsers.filter(user => {
    const userStatus = getMemberStatus(user);

    const matchesStatus =
      status === "all" || userStatus === status;

    const searchableText = [
      user.displayName,
      user.email,
      user.uid
    ].join(" ").toLowerCase();

    const matchesKeyword =
      !keyword || searchableText.includes(keyword);

    return matchesStatus && matchesKeyword;
  });
}

// ========================================
// HIỂN THỊ DANH SÁCH
// ========================================

function renderMemberTable() {
  const tbody = memberElements.tbody;

  if (!tbody) return;

  const filteredUsers = getFilteredMemberUsers();

  const total = filteredUsers.length;
  const totalPages = Math.max(1, Math.ceil(total / MEMBER_PAGE_SIZE));

  if (memberCurrentPage > totalPages) {
    memberCurrentPage = totalPages;
  }

  const start = (memberCurrentPage - 1) * MEMBER_PAGE_SIZE;

  const pageUsers = filteredUsers.slice(
    start,
    start + MEMBER_PAGE_SIZE
  );

  if (total === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="5" class="member-empty">
          Không tìm thấy thành viên phù hợp.
        </td>
      </tr>
    `;
  } else {
    tbody.innerHTML = pageUsers.map(user => {
      const status = getMemberStatus(user);

      const displayName =
        user.displayName ||
        user.email ||
        "Chưa có tên";

      const avatarLetter = escapeMemberHtml(
        displayName.charAt(0).toUpperCase()
      );

      return `
        <tr>
          <td>
            <div class="member-user">
              <div class="member-avatar">${avatarLetter}</div>

              <div class="member-user-info">
                <div class="member-user-name">
                  ${escapeMemberHtml(displayName)}
                </div>

                <div class="member-user-uid">
                  ${escapeMemberHtml(user.uid)}
                </div>
              </div>
            </div>
          </td>

          <td>${escapeMemberHtml(user.email || "—")}</td>

          <td>${escapeMemberHtml(formatMemberDate(user.createdAt))}</td>

          <td>
            <span class="member-status ${escapeMemberHtml(status)}">
              ${escapeMemberHtml(getMemberStatusLabel(status))}
            </span>
          </td>

          <td>
            <div class="member-actions">
              <button
                type="button"
                class="member-action-btn"
                data-member-action="detail"
                data-member-uid="${escapeMemberHtml(user.uid)}"
              >
                Chi tiết
              </button>

		
              ${
                status === "pending"
                  ? `
                    <button
                      type="button"
                      class="member-action-btn approve"
                      data-member-action="approve"
                      data-member-uid="${escapeMemberHtml(user.uid)}"
                    >Duyệt</button>

                    <button
                      type="button"
                      class="member-action-btn danger"
                      data-member-action="reject"
                      data-member-uid="${escapeMemberHtml(user.uid)}"
                    >Từ chối</button>

                    <button
                      type="button"
                      class="member-action-btn warning"
                      data-member-action="lock"
                      data-member-uid="${escapeMemberHtml(user.uid)}"
                    >Tạm khóa</button>
                  `
                  : ""
              }

              ${
                status === "approved"
                  ? `
                    <button
                      type="button"
                      class="member-action-btn warning"
                      data-member-action="lock"
                      data-member-uid="${escapeMemberHtml(user.uid)}"
                    >Tạm khóa</button>
                  `
                  : ""
              }

              ${
                status === "locked"
                  ? `
                    <button
                      type="button"
                      class="member-action-btn approve"
                      data-member-action="unlock"
                      data-member-uid="${escapeMemberHtml(user.uid)}"
                    >Mở khóa</button>
                  `
                  : ""
              }

              ${
                status === "rejected"
                  ? `
                    <button
                      type="button"
                      class="member-action-btn approve"
                      data-member-action="approve"
                      data-member-uid="${escapeMemberHtml(user.uid)}"
                    >Duyệt lại</button>
                  `
                  : ""
              }

              <button
                type="button"
                class="member-action-btn danger"
                data-member-action="delete"
                data-member-uid="${escapeMemberHtml(user.uid)}"
              >Xóa</button>

            </div>

          </td>
        </tr>
      `;
    }).join("");
  }

  memberElements.paginationInfo.textContent =
    total === 0
      ? "Chưa có dữ liệu"
      : `Hiển thị ${start + 1}–${Math.min(start + MEMBER_PAGE_SIZE, total)} / ${total} thành viên · Trang ${memberCurrentPage}/${totalPages}`;

  memberElements.prevPage.disabled = memberCurrentPage <= 1;
  memberElements.nextPage.disabled = memberCurrentPage >= totalPages;
}

// ========================================
// XEM CHI TIẾT
// ========================================

function showMemberDetail(uid) {
  const user = memberUsers.find(item => item.uid === uid);

  if (!user) return;

  const status = getMemberStatus(user);

  memberElements.modalTitle.textContent = "Thông tin thành viên";

  memberElements.modalBody.innerHTML = `
    <div style="padding:20px;line-height:2;">
      <p><strong>UID:</strong><br>${escapeMemberHtml(user.uid)}</p>
      <p><strong>Email:</strong><br>${escapeMemberHtml(user.email || "—")}</p>
      <p><strong>Họ tên:</strong><br>${escapeMemberHtml(user.displayName || "Chưa cập nhật")}</p>
      <p><strong>Vai trò:</strong><br>Thành viên</p>
      <p><strong>Trạng thái:</strong><br>${escapeMemberHtml(getMemberStatusLabel(status))}</p>
      <p><strong>Ngày đăng ký:</strong><br>${escapeMemberHtml(formatMemberDate(user.createdAt))}</p>
      <p><strong>Cập nhật gần nhất:</strong><br>${escapeMemberHtml(formatMemberDate(user.updatedAt))}</p>
    </div>
  `;

  memberElements.modalFooter.innerHTML = `
    <button type="button" class="member-btn" data-member-modal-close>
      Đóng
    </button>
  `;

  memberElements.modal.hidden = false;
}

// ========================================
// DUYỆT / TỪ CHỐI
// ========================================

async function updateMemberStatus(uid, status) {
  const user = memberUsers.find(item => item.uid === uid);

  if (!user) return;

  if (user.role !== "user") {
    showMemberMessage("Không được phép thao tác với tài khoản này.", "error");
    return;
  }

  const isApprove = status === "approved";

  const confirmed = window.confirm(
    isApprove
      ? `Bạn có chắc muốn duyệt tài khoản ${user.email || uid}?`
      : `Bạn có chắc muốn từ chối tài khoản ${user.email || uid}?`
  );

  if (!confirmed) return;

  try {
    showMemberMessage("Đang cập nhật trạng thái tài khoản...", "info");

    const result = await memberApiRequest("/admin/users/status", {
      method: "POST",
      body: JSON.stringify({
        uid,
        status
      })
    });

    showMemberMessage(
      result.message || "Cập nhật trạng thái thành công.",
      "success"
    );

    await loadMemberUsers();
  } catch (error) {
    console.error("Update member status error:", error);

    showMemberMessage(
      error.message || "Không thể cập nhật trạng thái tài khoản.",
      "error"
    );
  }
}


// ========================================
// TẠM KHÓA / MỞ KHÓA THÀNH VIÊN
// ========================================

async function toggleMemberLock(uid, action) {
  const user = memberUsers.find(item => item.uid === uid);

  if (!user || user.role !== "user") {
    showMemberMessage(
      "Không được phép thao tác với tài khoản này.",
      "error"
    );
    return;
  }

  const locking = action === "lock";

  const confirmed = window.confirm(
    locking
      ? `Tạm khóa tài khoản ${user.email || uid}?\n\nTài khoản sẽ không thể sử dụng các chức năng cần quyền thành viên. Dữ liệu vẫn được giữ nguyên.`
      : `Mở khóa tài khoản ${user.email || uid}?\n\nHệ thống sẽ khôi phục trạng thái trước khi khóa.`
  );

  if (!confirmed) return;

  try {
    showMemberMessage(
      locking
        ? "Đang tạm khóa tài khoản..."
        : "Đang mở khóa tài khoản...",
      "info"
    );

    const result = await memberApiRequest(
      "/admin/users/lock",
      {
        method: "POST",
        body: JSON.stringify({ uid, action })
      }
    );

    showMemberMessage(
      result.message ||
        (locking
          ? "Đã tạm khóa tài khoản."
          : "Đã mở khóa tài khoản."),
      "success"
    );

    await loadMemberUsers();

  } catch (error) {
    console.error("Toggle member lock error:", error);

    showMemberMessage(
      error.message || "Không thể cập nhật trạng thái khóa.",
      "error"
    );

    await loadMemberUsers();
  }
}


// ========================================
// XÓA TÀI KHOẢN - Data vẫn còn
// ========================================

async function deleteMemberAccount(uid) {
  const user = memberUsers.find(item => item.uid === uid);

  if (!user || user.role !== "user") {
    showMemberMessage(
      "Không được phép xóa tài khoản này.",
      "error"
    );
    return;
  }

  const identity = user.email || user.uid;

  const confirmed = window.confirm(
    `ANH CÓ CHẮC MUỐN XÓA TÀI KHOẢN NÀY?\n\n` +
    `Email: ${user.email || "Không có"}\n` +
    `UID: ${user.uid}\n\n` +
    `Tài khoản đăng nhập, hồ sơ Firestore, quyền RTDB và thành viên Chat sẽ bị xóa.\n\n` +
    `Note, Work, Vault, Map, tin nhắn và các dữ liệu cá nhân khác vẫn được giữ nguyên.\n\n` +
    `Thao tác này không thể hoàn tác.`
  );

  if (!confirmed) return;

  const typed = window.prompt(
    `Để xác nhận xóa, vui lòng nhập chính xác:\n${identity}`
  );

  if (typed === null) return;

  if (typed.trim() !== identity) {
    showMemberMessage(
      "Thông tin xác nhận không khớp. Tài khoản chưa bị xóa.",
      "error"
    );
    return;
  }

  try {
    showMemberMessage(
      "Đang xóa tài khoản và gỡ quyền truy cập...",
      "info"
    );

    const result = await memberApiRequest(
      "/admin/users/delete",
      {
        method: "POST",
        body: JSON.stringify({ uid })
      }
    );

    showMemberMessage(
      result.message || "Đã xóa tài khoản thành công.",
      "success"
    );

    await loadMemberUsers();

  } catch (error) {
    console.error("Delete member account error:", error);

    showMemberMessage(
      error.message || "Không thể xóa tài khoản.",
      "error"
    );

    // Tải lại để phản ánh trạng thái thực tế,
    // kể cả khi Worker báo lỗi giữa các bước.
    await loadMemberUsers();
  }
}


// ========================================
// GẮN SỰ KIỆN
// ========================================

function bindMemberEvents() {
  memberElements.refresh.addEventListener("click", loadMemberUsers);

  memberElements.search.addEventListener("input", () => {
    memberCurrentPage = 1;
    renderMemberTable();
  });

  memberElements.filter.addEventListener("change", () => {
    memberCurrentPage = 1;
    renderMemberTable();
  });

  memberElements.prevPage.addEventListener("click", () => {
    if (memberCurrentPage > 1) {
      memberCurrentPage--;
      renderMemberTable();
    }
  });

  memberElements.nextPage.addEventListener("click", () => {
    const totalPages = Math.max(
      1,
      Math.ceil(getFilteredMemberUsers().length / MEMBER_PAGE_SIZE)
    );

    if (memberCurrentPage < totalPages) {
      memberCurrentPage++;
      renderMemberTable();
    }
  });

  memberElements.tbody.addEventListener("click", event => {
    const button = event.target.closest("[data-member-action]");

    if (!button) return;

    const uid = button.dataset.memberUid;
    const action = button.dataset.memberAction;

    if (action === "detail") {
      showMemberDetail(uid);
    }

    if (action === "approve") {
      updateMemberStatus(uid, "approved");
    }

    if (action === "reject") {
      updateMemberStatus(uid, "rejected");
    }

    
    if (action === "delete") {
      deleteMemberAccount(uid);
    }

        if (action === "lock") {
      toggleMemberLock(uid, "lock");
    }

    if (action === "unlock") {
      toggleMemberLock(uid, "unlock");
    }

  });

  memberElements.modalClose.addEventListener("click", closeMemberModal);

  memberElements.modal.addEventListener("click", event => {
    if (event.target.closest("[data-member-modal-close]")) {
      closeMemberModal();
    }
  });
}

// ========================================
// TIỆN ÍCH
// ========================================

function escapeMemberHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

function formatMemberDate(value) {
  if (!value) return "—";

  let date;

  if (typeof value === "number") {
    date = new Date(value);
  } else if (typeof value === "string") {
    date = new Date(value);
  } else if (value.seconds) {
    date = new Date(value.seconds * 1000);
  } else if (value._seconds) {
    date = new Date(value._seconds * 1000);
  } else {
    return "—";
  }

  if (Number.isNaN(date.getTime())) return "—";

  return date.toLocaleString("vi-VN");
}

function showMemberMessage(message, type = "info") {
  memberElements.message.textContent = message;
  memberElements.message.hidden = false;

  const colors = {
    info: ["#bfdbfe", "#eff6ff", "#1d4ed8"],
    success: ["#a7f3d0", "#ecfdf5", "#047857"],
    error: ["#fecaca", "#fef2f2", "#b91c1c"]
  };

  const [border, background, color] = colors[type] || colors.info;

  Object.assign(memberElements.message.style, {
    borderColor: border,
    backgroundColor: background,
    color
  });
}

function hideMemberMessage() {
  memberElements.message.hidden = true;
  memberElements.message.textContent = "";
}

function setMemberLoading(loading) {
  memberElements.refresh.disabled = loading;

  memberElements.refresh.textContent = loading
    ? "Đang tải..."
    : "↻ Làm mới";
}

function closeMemberModal() {
  memberElements.modal.hidden = true;
}

// ========================================
// DỌN DẸP KHI RỜI TAB
// ========================================

export function destroyPage() {
  if (memberAbortController) {
    memberAbortController.abort();
    memberAbortController = null;
  }

  memberInitialized = false;
  memberLoading = false;
  memberUsers = [];
  memberCurrentPage = 1;

  memberElements = {};
}
