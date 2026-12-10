
/* =========================================================
   SMARTBOOK ADMIN - MAIN CONTROLLER
========================================================= */

const SMARTBOOK_ADMIN_API =
  "https://smartbook-api.truongthanh10101971.workers.dev";

const adminTabs = {
  duyethoso: {
    title: "Duyệt hồ sơ",
    description: "Quản lý và xét duyệt tài khoản thành viên.",
    html: "./pages/admin/tabs/duyethoso/duyethoso.html",
    css: "./pages/admin/tabs/duyethoso/duyethoso.css",
    module: "./tabs/duyethoso/duyethoso.js"
  },

  phanquyen: {
    title: "Phân quyền trang",
    description: "Cấp hoặc thu hồi quyền truy cập các trang Smartbook cho thành viên.",
    html: "./pages/admin/tabs/phanquyen/phanquyen.html",
    css: "./pages/admin/tabs/phanquyen/phanquyen.css",
    module: "./tabs/phanquyen/phanquyen.js"
  },

  openrouter: {
    title: "Cấu hình AI Today",
    description: "Quản lý OpenRouter API Key dùng chung cho hệ thống AI Today.",
    html: "./pages/admin/tabs/openrouter/openrouter.html",
    css: "./pages/admin/tabs/openrouter/openrouter.css",
    module: "./tabs/openrouter/openrouter.js"
  }
};

let adminInitialized = false;
let adminActive = false;
let activeAdminTab = null;
let activeAdminTabModule = null;
let adminClickHandler = null;
let adminTabRequestId = 0;

const adminTabModuleCache = new Map();

/* =========================================================
   1. KIỂM TRA QUYỀN ADMIN QUA WORKER
========================================================= */

async function verifyAdminAccess() {
  const auth = window.smartbookAuth;
  const user = auth?.currentUser;

  if (!user) {
    throw new Error("Bạn chưa đăng nhập Smartbook.");
  }

  const idToken = await user.getIdToken(true);

  const response = await fetch(
    `${SMARTBOOK_ADMIN_API}/auth/get-profile`,
    {
      method: "GET",
      headers: {
        Authorization: `Bearer ${idToken}`
      }
    }
  );

  const result = await response.json();

  if (
    !response.ok ||
    !result.success ||
    !result.profileExists ||
    !result.profile
  ) {
    throw new Error(
      result.message || "Không thể xác minh quyền quản trị."
    );
  }

  const profile = result.profile;

  if (
    profile.status !== "approved" ||
    profile.role !== "admin"
  ) {
    throw new Error("Tài khoản không có quyền quản trị Smartbook.");
  }

  return profile;
}



/* =========================================================
   2. HIỂN THỊ THÔNG BÁO TRONG TRANG ADMIN
========================================================= */

function adminShowMessage(message, type = "info") {
  const container = document.getElementById("admin-tab-content");

  if (!container) return;

  const colors = {
    info: "#2563eb",
    success: "#15803d",
    warning: "#b45309",
    error: "#dc2626"
  };

  const box = document.createElement("div");

  box.style.padding = "18px";
  box.style.borderRadius = "10px";
  box.style.background = "#f8fafc";
  box.style.border = "1px solid #e2e8f0";
  box.style.borderLeft = `4px solid ${colors[type] || colors.info}`;
  box.style.color = "#334155";
  box.style.fontSize = "14px";
  box.textContent = message;

  container.replaceChildren(box);
}

/* =========================================================
   3. NẠP CSS RIÊNG CỦA TAB
========================================================= */

function loadAdminTabCSS(tabId) {
  const tab = adminTabs[tabId];
  const styleId = `admin-tab-style-${tabId}`;

  if (!tab) {
    return Promise.reject(new Error("Tab không tồn tại."));
  }

  if (document.getElementById(styleId)) {
    return Promise.resolve();
  }

  return new Promise((resolve, reject) => {
    const link = document.createElement("link");

    link.id = styleId;
    link.rel = "stylesheet";
    link.href = `${tab.css}?v=${Date.now()}`;

    link.onload = resolve;

    link.onerror = () => {
      link.remove();
      reject(new Error(`Không tải được CSS tab ${tabId}.`));
    };

    document.head.appendChild(link);
  });
}

/* =========================================================
   4. NẠP MODULE CỦA TAB
========================================================= */

async function loadAdminTabModule(tabId) {
  let module = adminTabModuleCache.get(tabId);

  if (!module) {
    const tab = adminTabs[tabId];

    module = await import(tab.module);

    adminTabModuleCache.set(tabId, module);
  }

  return module;
}

/* =========================================================
   5. CHUYỂN TAB QUẢN TRỊ
========================================================= */

async function openAdminTab(tabId) {
  const tab = adminTabs[tabId];

  if (!tab || !adminActive) return;

  if (activeAdminTab === tabId) return;

  const requestId = ++adminTabRequestId;

  const container = document.getElementById("admin-tab-content");

  if (!container) return;

  container.textContent = "Đang tải chức năng...";

  try {
    const [htmlResponse, tabModule] = await Promise.all([
      fetch(`${tab.html}?v=${Date.now()}`, {
        cache: "no-store"
      }),
      loadAdminTabModule(tabId),
      loadAdminTabCSS(tabId)
    ]);

    if (!htmlResponse.ok) {
      throw new Error(`Không tải được giao diện tab ${tabId}.`);
    }

    const html = await htmlResponse.text();

    if (requestId !== adminTabRequestId || !adminActive) {
      return;
    }

    if (
      activeAdminTabModule &&
      activeAdminTabModule !== tabModule
    ) {
      activeAdminTabModule.destroyPage?.();
    }

    container.innerHTML = html;

    activeAdminTab = tabId;
    activeAdminTabModule = tabModule;

    const title = document.getElementById("admin-current-title");
    const description = document.getElementById(
      "admin-current-description"
    );

    if (title) title.textContent = tab.title;

    if (description) {
      description.textContent = tab.description;
    }

    document.querySelectorAll("[data-admin-tab]").forEach(button => {
      button.classList.toggle(
        "active",
        button.dataset.adminTab === tabId
      );
    });

    tabModule.initPage?.();

  } catch (error) {
    console.error("[SMARTBOOK ADMIN] Tab loading error:", error);

    if (requestId === adminTabRequestId) {
      adminShowMessage(
        error.message || "Không thể tải chức năng quản trị.",
        "error"
      );
    }
  }
}

/* =========================================================
   6. GẮN SỰ KIỆN MENU ADMIN
========================================================= */

function bindAdminNavigation() {
  const sidebar = document.querySelector(".admin-sidebar");

  if (!sidebar || adminClickHandler) return;

  adminClickHandler = event => {
    const button = event.target.closest("[data-admin-tab]");

    if (!button || !sidebar.contains(button)) return;

    openAdminTab(button.dataset.adminTab);
  };

  sidebar.addEventListener("click", adminClickHandler);
}

/* =========================================================
   7. KHỞI TẠO TRANG ADMIN
========================================================= */

export async function initPage() {
  if (adminInitialized) return;

  adminInitialized = true;
  adminActive = true;

  try {
    adminShowMessage("Đang xác minh quyền quản trị...");

    await verifyAdminAccess();

    if (!adminActive) return;

    bindAdminNavigation();

await openAdminTab("duyethoso");



  } catch (error) {
    console.error("[SMARTBOOK ADMIN] Access denied:", error);

    adminShowMessage(
      error.message || "Không thể truy cập khu vực quản trị.",
      "error"
    );
  }
}

/* =========================================================
   8. DỌN DẸP KHI RỜI TRANG ADMIN
========================================================= */

export function destroyPage() {
  adminActive = false;
  adminInitialized = false;

  adminTabRequestId++;

  if (activeAdminTabModule) {
    activeAdminTabModule.destroyPage?.();
  }

  const sidebar = document.querySelector(".admin-sidebar");

  if (sidebar && adminClickHandler) {
    sidebar.removeEventListener("click", adminClickHandler);
  }

  adminClickHandler = null;
  activeAdminTab = null;
  activeAdminTabModule = null;

  
}
