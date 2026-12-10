/* =========================================================
   SMARTBOOK - BỘ ĐIỀU HƯỚNG VÀ QUẢN LÝ TRANG
========================================================= */

export function createNavigation({
  pages,
  state,
  elements,
  showToast,
  getPageMarkup,
  getTableOfContentsMarkup
}) {
  const pageModuleCache = new Map();

  let activePageModule = null;
  let navigationRequestId = 0;

// Tổng số thông báo Chat trên menu.
let chatBadgeCount = 0;

// Cập nhật huy hiệu Chat trên cả menu PC và Mobile.
function setChatBadgeCount(count = 0) {
  chatBadgeCount = Math.max(
    0,
    Number(count) || 0
  );

  document.querySelectorAll("[data-chat-nav-badge]")
    .forEach(badge => {
      badge.textContent =
        chatBadgeCount > 99 ? "99+" : String(chatBadgeCount);

      badge.style.display =
        chatBadgeCount > 0 ? "inline-flex" : "none";
    });
}


  // UID cố định của Admin gốc Smartbook.
  const ROOT_ADMIN_UID = "RNDw6EjxJWWruUSWYspzO4AVRG62";

  // Danh sách trang User tuyệt đối không được cấp quyền admin.
  function getAccessiblePages() {
    const profile = state.userProfile;

    if (
      profile?.uid === ROOT_ADMIN_UID &&
      profile?.role === "admin" &&
      profile?.status === "approved"
    ) {
      return pages;
    }

    if (
      !profile ||
      profile.role !== "user" ||
      profile.status !== "approved"
    ) {
      return [];
    }

    return pages.filter(page =>
      page.id !== "admin" &&
      profile.permissions?.[page.id] === true
    );
  }

  function canAccessPage(pageId) {
    return getAccessiblePages().some(
      page => page.id === pageId
    );
  }

  /* -------------------------------------------------------
     1. NẠP CSS RIÊNG CỦA TRANG
  ------------------------------------------------------- */

  function loadPageCSS(pageId) {
    const styleId = `page-style-${pageId}`;

    if (document.getElementById(styleId)) {
      return Promise.resolve();
    }

    return new Promise((resolve, reject) => {
      const link = document.createElement("link");

      link.id = styleId;
      link.rel = "stylesheet";
      link.href = `./pages/${pageId}/${pageId}.css`;

      link.onload = resolve;

      link.onerror = () => {
        link.remove();
        reject(new Error(`Không tải được CSS của trang ${pageId}`));
      };

      document.head.appendChild(link);
    });
  }

  /* -------------------------------------------------------
     2. NẠP HTML / CSS / JS CỦA TRANG
  ------------------------------------------------------- */

  async function loadPageBundle(pageId) {
    const basePath = `./pages/${pageId}/${pageId}`;

const response = await fetch(
  `${basePath}.html?v=${Date.now()}`,
  { cache: "no-store" }
);

    if (!response.ok) {
      throw new Error(`Không tải được ${basePath}.html`);
    }

    const html = await response.text();
    let pageModule = pageModuleCache.get(pageId);

    if (!pageModule) {
      pageModule = await import(`../pages/${pageId}/${pageId}.js`);
      pageModuleCache.set(pageId, pageModule);
    }

    await loadPageCSS(pageId);

    return {
      html,
      module: pageModule
    };
  }

  /* -------------------------------------------------------
     3. VẼ MENU PC VÀ MOBILE
  ------------------------------------------------------- */

    function renderNavigation() {
    const accessiblePages = getAccessiblePages();

    const navMarkup = accessiblePages.map(page => `
  <button
    class="nav-item ${state.activePage === page.id ? "active" : ""}"
    type="button"
    data-page="${page.id}"
    style="position:relative;"
  >
    <span class="nav-symbol">${page.icon}</span>
    <span>${page.label}</span>

    ${
      page.id === "chat"
        ? `
          <span
            data-chat-nav-badge
            style="
              display:${chatBadgeCount > 0 ? "inline-flex" : "none"};
              position:absolute;
              top:2px;
              right:4px;
              min-width:18px;
              height:18px;
              padding:0 5px;
              align-items:center;
              justify-content:center;
              border-radius:20px;
              background:#dc2626;
              color:#ffffff;
              font-size:11px;
              font-weight:700;
              line-height:18px;
              z-index:5;
            "
          >${chatBadgeCount > 99 ? "99+" : chatBadgeCount}</span>
        `
        : ""
    }
  </button>
`).join("");

    elements.desktopNav.innerHTML = navMarkup;
    elements.mobileNav.innerHTML = navMarkup;
  }

  /* -------------------------------------------------------
     4. CHUYỂN TRANG
  ------------------------------------------------------- */

  async function navigateTo(pageId, direction = null) {
    const accessiblePages = getAccessiblePages();
    const pageIndex = accessiblePages.findIndex(
      page => page.id === pageId
    );

    if (pageIndex === -1) {
      showToast(
        "Bạn chưa được Admin cấp quyền truy cập trang này.",
        "warning"
      );
      return;
    }

    const requestId = ++navigationRequestId;

    // Không tải lại trang hiện đang mở.
    if (
      pageId === state.activePage &&
      elements.activePage.innerHTML.trim() !== ""
    ) {
      return;
    }

      const previousIndex = accessiblePages.findIndex(
      page => page.id === state.activePage
    );

    let pageDirection = direction;

    if (!pageDirection) {
      pageDirection =
        pageIndex >= previousIndex ? "next" : "prev";
    }

    let pageMarkup = "";
    let nextPageModule = null;

    // Các trang có bộ HTML / CSS / JS riêng.
    const modulePages = [
      "home",
      "chat",
      "calendar",
      "note",
      "work",
      "person",
      "health",
      "map",
      "infor",
      "admin"
    ];

    if (modulePages.includes(pageId)) {
      try {
        const bundle = await loadPageBundle(pageId);
pageMarkup = bundle.html;
nextPageModule = bundle.module;

      } catch (error) {
console.error("[SMARTBOOK] Đang dùng HTML dự phòng:", pageId, error);
        console.error(`Lỗi tải trang ${pageId}:`, error);

        pageMarkup = getPageMarkup(pageId);

        showToast(
          `Không tải được tài nguyên của trang ${pageId}. Đang dùng giao diện dự phòng.`,
          "warning"
        );
      }
    } else {
      pageMarkup = pageId === "toc"
        ? getTableOfContentsMarkup()
        : getPageMarkup(pageId);
    }

    // Bỏ kết quả tải cũ nếu người dùng đã chuyển trang khác.
    if (requestId !== navigationRequestId) return;

    // Dọn dẹp trang cũ.
    if (activePageModule && activePageModule !== nextPageModule) {
      activePageModule.destroyPage?.();
    }

    state.activePage = pageId;

const currentPage = accessiblePages[pageIndex];

    elements.activePage.classList.remove(
      "turn-next",
      "turn-prev"
    );

    elements.activePage.innerHTML = pageMarkup;

    activePageModule = nextPageModule;

    // Khởi tạo JavaScript riêng của trang.
    if (activePageModule) {
      activePageModule.initPage?.();
    }

    // Hiệu ứng chuyển trang.
    void elements.activePage.offsetWidth;

    elements.activePage.classList.add(
      pageDirection === "prev" ? "turn-prev" : "turn-next"
    );

    // Cập nhật chỉ báo trang Mobile.
      elements.pageCount.textContent =
      `${String(pageIndex + 1).padStart(2, "0")} / ` +
      `${String(accessiblePages.length).padStart(2, "0")}`;

    elements.pageTitle.textContent = currentPage.label;

    renderNavigation();
  }

  /* -------------------------------------------------------
     5. LẬT TRANG TRƯỚC / SAU
  ------------------------------------------------------- */

    function turnPage(step) {
    const accessiblePages = getAccessiblePages();

    const currentIndex = accessiblePages.findIndex(
      page => page.id === state.activePage
    );

    if (currentIndex === -1) {
      if (accessiblePages.length > 0) {
        navigateTo(accessiblePages[0].id);
      }
      return;
    }

    const nextIndex = Math.max(
      0,
      Math.min(
        accessiblePages.length - 1,
        currentIndex + step
      )
    );

    if (nextIndex === currentIndex) return;

    navigateTo(
      accessiblePages[nextIndex].id,
      step > 0 ? "next" : "prev"
    );
  }

  /* -------------------------------------------------------
     6. GẮN SỰ KIỆN MENU VÀ NÚT LẬT TRANG
  ------------------------------------------------------- */

  function bindNavigationEvents() {
    document.addEventListener("click", event => {
      const target = event.target.closest("[data-page]");

      if (target) {
        navigateTo(target.dataset.page);
      }
    });

    document
      .getElementById("previous-page-btn")
      ?.addEventListener("click", () => turnPage(-1));

    document
      .getElementById("next-page-btn")
      ?.addEventListener("click", () => turnPage(1));

        document
      .getElementById("brand-home-btn")
      ?.addEventListener("click", () => {
        if (canAccessPage("home")) {
          navigateTo("home", "prev");
        } else {
          const accessiblePages = getAccessiblePages();

          if (accessiblePages.length > 0) {
            navigateTo(accessiblePages[0].id, "prev");
          }
        }
      });
     }
  /* -------------------------------------------------------
     7. XỬ LÝ VUỐT TRANG MOBILE
  ------------------------------------------------------- */

  function canStartPageSwipe(target) {
    if (!target) return false;

    const excludedElement = target.closest(
      "button, a, input, textarea, select, option, label, " +
      "video, audio, iframe, [contenteditable='true'], [data-no-page-swipe]"
    );

    if (excludedElement) return false;

    const scrollArea = target.closest(
      "[data-scrollable], .scrollable, .overflow-auto, .overflow-y-auto"
    );

    if (
      scrollArea &&
      scrollArea.scrollHeight > scrollArea.clientHeight + 2
    ) {
      return false;
    }

    return true;
  }

  function resetSwipeState() {
    state.touchStartX = null;
    state.touchStartY = null;
    state.touchCanTurnPage = false;
  }

  function bindSwipeEvents() {
    elements.pageStage.addEventListener("touchstart", event => {
      if (
        window.innerWidth > 760 ||
        event.touches.length !== 1
      ) {
        resetSwipeState();
        return;
      }

      const touch = event.touches[0];

      state.touchStartX = touch.clientX;
      state.touchStartY = touch.clientY;
      state.touchCanTurnPage = canStartPageSwipe(event.target);

    }, { passive: true });

    elements.pageStage.addEventListener("touchend", event => {
      if (
        window.innerWidth > 760 ||
        state.touchStartX === null
      ) {
        resetSwipeState();
        return;
      }

      const deltaX =
        event.changedTouches[0].clientX - state.touchStartX;

      const deltaY =
        event.changedTouches[0].clientY - state.touchStartY;

      const canTurn = state.touchCanTurnPage;

      resetSwipeState();

      if (
        canTurn &&
        Math.abs(deltaX) >= 65 &&
        Math.abs(deltaX) > Math.abs(deltaY) * 1.35
      ) {
        if (deltaX < 0) {
          turnPage(1);
        } else {
          turnPage(-1);
        }
      }

    }, { passive: true });

    elements.pageStage.addEventListener(
      "touchcancel",
      resetSwipeState,
      { passive: true }
    );
  }

  /* -------------------------------------------------------
     8. KHỞI TẠO ĐIỀU HƯỚNG
  ------------------------------------------------------- */

  function init() {
    bindNavigationEvents();
    bindSwipeEvents();
    renderNavigation();
  }

  return {
  init,
  navigateTo,
  turnPage,
  renderNavigation,
  setChatBadgeCount
};
}