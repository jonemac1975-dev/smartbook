/* =========================================================
   SMARTBOOK - ĐIỀU KHIỂN GIAO DIỆN TỔNG THỂ
   Lưu ý: Giai đoạn này là giao diện mẫu. Firebase Auth và dữ liệu
   thật sẽ được kết nối ở các bước chức năng tiếp theo.
   ========================================================= */
import { createNavigation } from "./navigation.js";
import { startChatPresence } from "../pages/chat/chat-presence.js";
import { startChatUnreadTracker } from "./chat-unread.js";
import { app, auth, db, rtdb} from "./firebase-config.js";
window.smartbookAuth = auth;
import { onAuthStateChanged, signInWithEmailAndPassword, createUserWithEmailAndPassword, signOut} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-auth.js";
import { createAndSaveVault, hasSavedVault, resetSavedVaultPasswordWithRecoveryKey, unlockSavedVaultWithPassword} from "../scripts/vault-storage.js";




// API trung tâm Smartbook.
// =========================================================
// SMARTBOOK - WORKER API
// =========================================================
const SMARTBOOK_API =
  "https://smartbook-api.truongthanh10101971.workers.dev";

// =========================================================
// TẠO HỒ SƠ FIRESTORE SAU KHI ĐĂNG KÝ FIREBASE AUTH
// =========================================================
async function registerUserProfile(user) {
  if (!user) {
    throw new Error("Không tìm thấy tài khoản Firebase.");
  }

  const idToken = await user.getIdToken(true);

  const response = await fetch(
    `${SMARTBOOK_API}/auth/register-profile`,
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${idToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({})
    }
  );

  const result = await response.json();

  if (!response.ok || !result.success) {
    throw new Error(
      result.message || "Không thể tạo hồ sơ tài khoản."
    );
  }

  return result;
}

// Hiển thị biểu mẫu yêu cầu mật khẩu bảo mật Vault.


/* =========================================================
   SMARTBOOK VAULT - MỞ KHÓA VÀ KHÔI PHỤC MẬT KHẨU
   - Mở khóa bằng mật khẩu Vault.
   - Khôi phục bằng Recovery Key khi quên mật khẩu.
   - Chỉ cập nhật Password Envelope.
   - Giữ nguyên Master Key và dữ liệu đã mã hóa.
========================================================= */

function showUnlockVaultForm(user, profile, checkId) {
  const modal = document.getElementById("global-modal");
  const content = document.getElementById("global-modal-content");

  if (!modal || !content) {
    showToast("Không tìm thấy cửa sổ mở khóa Vault.", "error");
    return;
  }

  // Kiểm tra phiên đăng nhập hiện tại.
  function isCurrentSession() {
    return (
      checkId === authStateCheckId &&
      auth.currentUser &&
      auth.currentUser.uid === user.uid
    );
  }

  // =======================================================
  // GIAO DIỆN MỞ KHÓA BẰNG MẬT KHẨU
  // =======================================================
  function renderUnlockForm() {
    content.innerHTML = `
      <div class="security-form">
        <div class="security-form-header">
          <h2>Mở khóa Smartbook</h2>
          <p>
            Tài khoản đã được xác thực.
            Vui lòng nhập mật khẩu bảo mật để mở khóa dữ liệu.
          </p>
        </div>

        <form id="vault-unlock-form">
          <div class="form-group">
            <label for="vault-unlock-password">
              Mật khẩu bảo mật Vault
            </label>

            <input
              type="password"
              id="vault-unlock-password"
              name="password"
              autocomplete="current-password"
              placeholder="Nhập mật khẩu Vault"
              required
              autofocus
            />
          </div>

          <button
            type="button"
            id="vault-forgot-password"
            class="vault-forgot-password-link"
          >
            Quên mật khẩu bảo mật?
          </button>

          <button type="submit" id="vault-unlock-submit">
            Mở khóa và vào Smartbook
          </button>
        </form>

        <p class="security-form-note">
          Master Key và dữ liệu cá nhân được bảo vệ bằng mã hóa đầu cuối.
        </p>
      </div>
    `;

    const form = content.querySelector("#vault-unlock-form");
    const submitButton = content.querySelector("#vault-unlock-submit");
    const forgotButton = content.querySelector("#vault-forgot-password");

    // Mở biểu mẫu khôi phục mật khẩu.
    forgotButton.addEventListener("click", () => {
      renderRecoveryForm();
    });

    // Xử lý mở khóa Vault bằng mật khẩu.
    form.addEventListener("submit", async (event) => {
      event.preventDefault();

      const formData = new FormData(form);
      const password = String(formData.get("password") || "");

      if (!password) {
        showToast("Vui lòng nhập mật khẩu Vault.", "warning");
        return;
      }

      submitButton.disabled = true;
      submitButton.textContent = "Đang mở khóa...";

      try {
        await unlockSavedVaultWithPassword({
          uid: user.uid,
          password
        });

        // Không tiếp tục nếu phiên xác thực đã thay đổi.
        if (!isCurrentSession()) return;

        modal.classList.add("is-hidden");

        showToast("Mở khóa Vault thành công.", "success");

        // Chỉ vào Smartbook sau khi Vault được mở khóa.
        startApp(
          user.email || "Smartbook User",
          profile
        );

      } catch (error) {
        console.error("Lỗi mở khóa Vault:", error);

        showToast(
          error.message ||
          "Không thể mở khóa Vault. Vui lòng kiểm tra mật khẩu.",
          "error"
        );

        submitButton.disabled = false;
        submitButton.textContent = "Mở khóa và vào Smartbook";

        const passwordInput = form.querySelector(
          "#vault-unlock-password"
        );

        passwordInput.value = "";
        passwordInput.focus();
      }
    });
  }

  // =======================================================
  // GIAO DIỆN KHÔI PHỤC BẰNG RECOVERY KEY
  // =======================================================
  function renderRecoveryForm() {
    content.innerHTML = `
      <div class="security-form security-recovery-form">

        <div class="security-form-header">
          <p class="eyebrow">SMARTBOOK SECURITY</p>

          <h2>Khôi phục mật khẩu két</h2>

          <p>
            Nhập Recovery Key đã được cấp khi tạo két,
            sau đó thiết lập mật khẩu bảo mật mới.
          </p>
        </div>

        <form id="vault-recovery-form">

          <div class="form-group">
            <label for="vault-recovery-key">
              Recovery Key
            </label>

            <textarea
              id="vault-recovery-key"
              name="recoveryKey"
              rows="3"
              autocomplete="off"
              spellcheck="false"
              placeholder="Dán Recovery Key vào đây"
              required
            ></textarea>
          </div>

          <div class="form-group">
            <label for="vault-recovery-new-password">
              Mật khẩu bảo mật mới
            </label>

            <input
              type="password"
              id="vault-recovery-new-password"
              name="newPassword"
              minlength="12"
              maxlength="1024"
              autocomplete="new-password"
              placeholder="Ít nhất 12 ký tự"
              required
            />
          </div>

          <div class="form-group">
            <label for="vault-recovery-confirm-password">
              Xác nhận mật khẩu mới
            </label>

            <input
              type="password"
              id="vault-recovery-confirm-password"
              name="confirmPassword"
              minlength="12"
              maxlength="1024"
              autocomplete="new-password"
              placeholder="Nhập lại mật khẩu mới"
              required
            />
          </div>

          <p class="auth-note">
            Master Key, Recovery Key và dữ liệu đã mã hóa
            sẽ được giữ nguyên.
          </p>

          <button
            type="submit"
            id="vault-recovery-submit"
          >
            Khôi phục và đổi mật khẩu
          </button>

          <button
            type="button"
            id="vault-recovery-back"
            class="btn btn-outline btn-full"
          >
            Quay lại
          </button>

        </form>
      </div>
    `;

    const form = content.querySelector("#vault-recovery-form");

    const recoveryKeyInput = content.querySelector(
      "#vault-recovery-key"
    );

    const newPasswordInput = content.querySelector(
      "#vault-recovery-new-password"
    );

    const confirmPasswordInput = content.querySelector(
      "#vault-recovery-confirm-password"
    );

    const submitButton = content.querySelector(
      "#vault-recovery-submit"
    );

    const backButton = content.querySelector(
      "#vault-recovery-back"
    );

    // Quay lại biểu mẫu mở khóa.
    backButton.addEventListener("click", () => {
      renderUnlockForm();
    });

    // Xử lý khôi phục Master Key và đặt mật khẩu mới.
    form.addEventListener("submit", async (event) => {
      event.preventDefault();

      const recoveryKey = recoveryKeyInput.value.trim();
      const newPassword = newPasswordInput.value;
      const confirmPassword = confirmPasswordInput.value;

      if (!recoveryKey) {
        showToast("Vui lòng nhập Recovery Key.", "warning");
        recoveryKeyInput.focus();
        return;
      }

      if (newPassword.length < 12) {
        showToast(
          "Mật khẩu mới phải có ít nhất 12 ký tự.",
          "warning"
        );
        newPasswordInput.focus();
        return;
      }

      if (newPassword !== confirmPassword) {
        showToast(
          "Hai mật khẩu mới không khớp nhau.",
          "warning"
        );
        confirmPasswordInput.value = "";
        confirmPasswordInput.focus();
        return;
      }

      if (!isCurrentSession()) {
        showToast(
          "Phiên đăng nhập đã thay đổi. Vui lòng đăng nhập lại.",
          "error"
        );
        return;
      }

      submitButton.disabled = true;
      backButton.disabled = true;
      submitButton.textContent = "Đang khôi phục Vault...";

      try {
        // Khôi phục Master Key cũ bằng Recovery Key.
        // Chỉ cập nhật Password Envelope, không tạo Vault mới.
        const result = await resetSavedVaultPasswordWithRecoveryKey({
          uid: user.uid,
          recoveryKey,
          newPassword
        });

        if (!result || result.success !== true) {
          throw new Error(
            result?.message ||
            "Không thể khôi phục mật khẩu Vault."
          );
        }

        // Kiểm tra lại phiên xác thực sau khi khôi phục.
        if (!isCurrentSession()) return;

        // Hàm reset đã khôi phục Master Key và mở phiên Vault.
        modal.classList.add("is-hidden");

        showToast(
          "Khôi phục Vault thành công. Đang mở Smartbook...",
          "success"
        );

        // Vào Smartbook sau khi Password Envelope đã cập nhật.
        startApp(
          user.email || "Smartbook User",
          profile
        );

      } catch (error) {
        console.error("Lỗi khôi phục mật khẩu Vault:", error);

        showToast(
          error.message ||
          "Khôi phục thất bại. Vui lòng kiểm tra Recovery Key.",
          "error"
        );

        submitButton.disabled = false;
        backButton.disabled = false;
        submitButton.textContent = "Khôi phục và đổi mật khẩu";

        // Xóa hai ô mật khẩu mới, giữ Recovery Key để người dùng kiểm tra.
        newPasswordInput.value = "";
        confirmPasswordInput.value = "";
        newPasswordInput.focus();
      }
    });
  }

  // Hiển thị form mở khóa ban đầu.
  renderUnlockForm();

  modal.classList.remove("is-hidden");
}

/* =========================================================
   ĐỔI MẬT KHẨU KÉT BẰNG RECOVERY KEY

   Hiển thị biểu mẫu:
   - Recovery Key.
   - Mật khẩu mới.
   - Xác nhận mật khẩu mới.

   Chỉ đóng biểu mẫu và thông báo thành công khi
   Firestore đã cập nhật Password Envelope.
   ========================================================= */

function showResetVaultPasswordForm(uid) {
  const modal = document.getElementById("global-modal");
  const content = document.getElementById("global-modal-content");

  if (!modal || !content) {
    showToast("Không tìm thấy cửa sổ bảo mật.", "error");
    return;
  }

  content.innerHTML = `
    <div class="security-reset-password">
      <p class="eyebrow">SMARTBOOK SECURITY</p>
      <h2>Khôi phục mật khẩu két</h2>
      <p>
        Nhập Recovery Key đã được cấp khi tạo két,
        sau đó thiết lập mật khẩu bảo mật mới.
      </p>

      <form id="reset-vault-password-form">
        <label for="reset-recovery-key">Recovery Key</label>
        <textarea
          id="reset-recovery-key"
          name="recoveryKey"
          rows="3"
          autocomplete="off"
          spellcheck="false"
          placeholder="Dán Recovery Key vào đây"
          required
        ></textarea>

        <label for="reset-vault-new-password">
          Mật khẩu bảo mật mới
        </label>
        <input
          id="reset-vault-new-password"
          name="newPassword"
          type="password"
          minlength="12"
          maxlength="1024"
          autocomplete="new-password"
          placeholder="Ít nhất 12 ký tự"
          required
        >

        <label for="reset-vault-confirm-password">
          Xác nhận mật khẩu mới
        </label>
        <input
          id="reset-vault-confirm-password"
          name="confirmPassword"
          type="password"
          minlength="12"
          maxlength="1024"
          autocomplete="new-password"
          placeholder="Nhập lại mật khẩu mới"
          required
        >

        <p class="auth-note">
          Master Key, Recovery Key và dữ liệu đã mã hóa
          sẽ được giữ nguyên.
        </p>

        <button
          class="btn btn-primary btn-full"
          id="reset-vault-password-submit"
          type="submit"
        >
          Khôi phục và đổi mật khẩu
        </button>

        <button
          class="btn btn-outline btn-full"
          id="reset-vault-password-back"
          type="button"
        >
          Quay lại
        </button>
      </form>
    </div>
  `;

  modal.classList.remove("is-hidden");

  const form = document.getElementById(
    "reset-vault-password-form"
  );

  const submitButton = document.getElementById(
    "reset-vault-password-submit"
  );

  const backButton = document.getElementById(
    "reset-vault-password-back"
  );

  // Quay lại Trung tâm bảo mật.
  backButton.addEventListener("click", () => {
    openSecurityCenter();
  });

  // Xử lý xác minh Recovery Key và cập nhật mật khẩu.
  form.addEventListener("submit", async (event) => {
    event.preventDefault();

    const formData = new FormData(form);

    const recoveryKey = String(
      formData.get("recoveryKey") || ""
    ).trim();

    const newPassword = String(
      formData.get("newPassword") || ""
    );

    const confirmPassword = String(
      formData.get("confirmPassword") || ""
    );

    if (newPassword.length < 12) {
      showToast(
        "Mật khẩu mới phải có ít nhất 12 ký tự.",
        "error"
      );
      return;
    }

    if (newPassword !== confirmPassword) {
      showToast(
        "Mật khẩu xác nhận không khớp.",
        "error"
      );
      return;
    }

    if (!recoveryKey) {
      showToast("Vui lòng nhập Recovery Key.", "error");
      return;
    }

    submitButton.disabled = true;
    submitButton.textContent = "Đang xác minh và cập nhật...";

    try {
      const result =
        await resetSavedVaultPasswordWithRecoveryKey({
          uid,
          recoveryKey,
          newPassword
        });

      if (!result?.success) {
        throw new Error(
          "Không thể cập nhật mật khẩu két."
        );
      }

      // Không giữ Recovery Key trong biểu mẫu sau khi dùng.
      form.reset();

      modal.classList.add("is-hidden");

      showToast(
        "Đổi mật khẩu két thành công. Vault đã được mở khóa.",
        "success"
      );

    } catch (error) {
      console.error(
        "Lỗi khôi phục mật khẩu Vault:",
        error
      );

      showToast(
        error.message ||
        "Không thể khôi phục mật khẩu. Vui lòng kiểm tra Recovery Key.",
        "error"
      );

      submitButton.disabled = false;
      submitButton.textContent =
        "Khôi phục và đổi mật khẩu";
    }
  });
}

// =========================================================
// SMARTBOOK - ĐỌC HỒ SƠ TÀI KHOẢN
// =========================================================
async function getUserProfile(user) {
  if (!user) {
    throw new Error("Không tìm thấy tài khoản Firebase.");
  }

  const idToken = await user.getIdToken(true);

  const response = await fetch(
    `${SMARTBOOK_API}/auth/get-profile`,
    {
      method: "GET",
      headers: {
        "Authorization": `Bearer ${idToken}`
      }
    }
  );

  const result = await response.json();

  if (!response.ok || !result.success || !result.profileExists) {
    throw new Error(
      result.message || "Không thể xác minh hồ sơ tài khoản."
    );
  }

  return result.profile;
}

/* 1. KHAI BÁO DANH SÁCH TRANG VÀ TRẠNG THÁI ỨNG DỤNG */
const pages = [
  { id: "home", label: "Home", icon: "⌂", hint: "Trang chủ" },
  { id: "toc", label: "Index", icon: "▤", hint: "Các trang Smartbook" },
  { id: "chat", label: "Chat", icon: "☏", hint: "Trò chuyện" },
  { id: "calendar", label: "Calendar", icon: "▦", hint: "Lịch" },
  { id: "note", label: "Note", icon: "✎", hint: "Ghi chú" },
  { id: "work", label: "Work", icon: "▣", hint: "Công việc" },
  { id: "person", label: "Person", icon: "♙", hint: "Cá nhân" },
  { id: "health", label: "Health", icon: "♡", hint: "Sức khỏe" },
  { id: "map", label: "Map", icon: "⌖", hint: "Bản đồ" },
  { id: "infor", label: "Explore", icon: "✦", hint: "Khám phá & sáng tạo" },
  { id: "admin", label: "Admin", icon: "⚙", hint: "Quản trị hệ thống", adminOnly: true }
];

/* 1.2. TRẠNG THÁI ĐIỀU HƯỚNG VÀ VUỐT TRANG */
const state = {
  activePage: "home",
  userProfile: null,
  authMode: "login",

  // Tọa độ bắt đầu của thao tác vuốt.
  touchStartX: null,
  touchStartY: null,

  // Xác định thao tác hiện tại có được phép lật trang hay không.
  touchCanTurnPage: false
};

// Đánh dấu quá trình đăng ký tài khoản
let isRegistering = false;
let authStateCheckId = 0;
// Presence được quản lý ở cấp toàn ứng dụng.
let smartbookPresenceStopper = null;
// Listener đếm tin nhắn Chat chưa đọc toàn ứng dụng.
let smartbookChatUnreadStopper = null;

const elements = {
  cover: document.getElementById("cover-screen"),
  app: document.getElementById("app-shell"),
  activePage: document.getElementById("active-page"),
  desktopNav: document.getElementById("desktop-nav"),
  mobileNav: document.getElementById("mobile-nav"),
  pageCount: document.getElementById("mobile-page-count"),
  pageTitle: document.getElementById("page-title-indicator"),
  authModal: document.getElementById("auth-modal"),
  authTitle: document.getElementById("auth-modal-title"),
  authForm: document.getElementById("auth-form"),
  confirmPasswordWrap: document.getElementById("confirm-password-wrap"),
  authSubmit: document.getElementById("auth-submit-btn"),
  authSwitchText: document.getElementById("auth-switch-text"),
  toastRegion: document.getElementById("toast-region"),
  pageStage: document.getElementById("page-stage")
};


// =========================================================
// SMARTBOOK - ĐỒNG BỘ TRẠNG THÁI FIREBASE AUTH + BẢO MẬT
// =========================================================
onAuthStateChanged(auth, async (user) => {
  const checkId = ++authStateCheckId;

  // Dừng và chờ Presence của phiên trước hoàn tất.
if (smartbookPresenceStopper) {
  const stopPresence = smartbookPresenceStopper;
  smartbookPresenceStopper = null;

  await stopPresence();
}

// Dừng bộ đếm Chat của phiên tài khoản trước.
if (smartbookChatUnreadStopper) {
  smartbookChatUnreadStopper();
  smartbookChatUnreadStopper = null;
}

navigation.setChatBadgeCount(0);

  // Người dùng chưa đăng nhập.
  if (!user) {
    state.userProfile = null;
    state.activePage = "home";

    elements.app.classList.add("is-hidden");
    elements.cover.classList.remove("is-hidden");

    const modal = document.getElementById("global-modal");
    if (modal) modal.classList.add("is-hidden");

    return;
  }

  // Bỏ qua phiên đăng nhập tạm thời khi đăng ký.
  if (isRegistering) {
    return;
  }

  // Chưa cho mở ứng dụng trong lúc xác minh.
  elements.app.classList.add("is-hidden");

  try {
    // Bước 1: Xác minh hồ sơ tài khoản qua Worker.
    const profile = await getUserProfile(user);

    if (checkId !== authStateCheckId) {
      return;
    }

    const isApproved = profile.status === "approved";
    const isAdmin = profile.role === "admin";


    // Bước 2: Kiểm tra quyền truy cập.
    if (!isApproved && !isAdmin) {
      showToast(
        "Tài khoản đang chờ quản trị viên duyệt.",
        "warning"
      );

      await signOut(auth);
      return;
    }

    // Chỉ sử dụng hồ sơ vừa được Worker xác minh.
    state.userProfile = {
      ...profile,
      uid: profile.uid || user.uid
    };

    // Bước 3: Kiểm tra Vault.
    const vaultExists = await hasSavedVault({
      uid: user.uid
    });


    if (checkId !== authStateCheckId) {
      return;
    }

    // Bước 4: Tài khoản chưa có Vault thì tạo Vault mới.
    if (!vaultExists) {

      await showCreateVaultForm(user.uid, () => {

        // Kiểm tra phiên đăng nhập vẫn còn hợp lệ.
        if (
          checkId !== authStateCheckId ||
          !auth.currentUser ||
          auth.currentUser.uid !== user.uid
        ) {
          return;
        }

        // Chỉ vào Smartbook sau khi xác nhận Recovery Key.
        startApp(
          user.email || "Smartbook User",
          state.userProfile
        );
      });

      return;
    }

    // Bước 5: Vault đã tồn tại thì yêu cầu mật khẩu bảo mật.
    showUnlockVaultForm(
      user,
      state.userProfile,
      checkId
    );

  } catch (error) {
    console.error(
      "Smartbook Authentication / Vault Error:",
      error
    );

    if (checkId !== authStateCheckId) {
      return;
    }

    showToast(
      error.message || "Không thể xác minh hoặc kiểm tra Vault.",
      "error"
    );

    await signOut(auth);
  }
});


// =========================================================
// SMARTBOOK - CHỨC NĂNG ĐĂNG XUẤT
// =========================================================
const logoutButton = document.getElementById("logout-btn");

if (logoutButton) {
  logoutButton.addEventListener("click", async () => {
    try {
      logoutButton.disabled = true;

      // Xóa Presence trước khi Firebase đăng xuất.
if (smartbookPresenceStopper) {
  await smartbookPresenceStopper();
  smartbookPresenceStopper = null;
}

// Chỉ đăng xuất sau khi đã xử lý Presence.
await signOut(auth);

showToast("Đã đăng xuất thành công.", "success");

    } catch (error) {
      console.error("Smartbook Logout Error:", error);

      showToast(
        error.message || "Không thể đăng xuất. Vui lòng thử lại.",
        "error"
      );

    } finally {
      logoutButton.disabled = false;
    }
  });
}


/**
 * Nạp HTML, CSS và JS của một trang.
 */
async function loadPageBundle(pageId) {
  const basePath = `./pages/${pageId}/${pageId}`;

  const response = await fetch(`${basePath}.html`);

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



/* 2. HÀM TẠO NỘI DUNG DỰ PHÒNG CHO CÁC TRANG CHƯA TÁCH FILE */
function getPageMarkup(pageId) {
  if (pageId === "toc") {
    return getTableOfContentsMarkup();
  }

  const content = {
    work: {
      overline: "WORK TIMELINE",
      title: "Work",
      lead: "Quản lý công việc theo chủ đề và timeline ngày, nội dung, hình ảnh, video, liên kết.",
      cards: [
        ["▣", "Chủ đề", "Danh sách các chủ đề công việc."],
        ["◷", "Timeline", "Các mốc thời gian và nội dung."],
        ["▧", "Tư liệu", "Hình ảnh, video và đường dẫn."]
      ]
    },

    person: {
      overline: "PERSONAL PROFILE",
      title: "Person",
      lead: "Hồ sơ cá nhân và giấy tờ tùy thân. Thông tin sẽ được bảo vệ theo quyền truy cập tài khoản.",
      cards: [
        ["♙", "Thông tin cá nhân", "Thông tin hồ sơ cơ bản."],
        ["▤", "Giấy tờ tùy thân", "Danh sách giấy tờ và hình ảnh."],
        ["☁", "Lưu trữ", "Ảnh được lưu trữ qua Cloudinary."]
      ]
    },

    health: {
      overline: "HEALTH RECORD",
      title: "Health",
      lead: "Hồ sơ sức khỏe gồm huyết áp, lịch sử bệnh tật và lịch sử khám chữa bệnh.",
      cards: [
        ["♡", "Huyết áp", "Theo dõi chỉ số theo thời gian."],
        ["＋", "Bệnh tật", "Lưu lịch sử bệnh tật."],
        ["▤", "Khám chữa bệnh", "Lưu thông tin và hồ sơ khám."]
      ]
    },

    map: {
      overline: "YOUR PLACES",
      title: "Map",
      lead: "Bản đồ, xác định vị trí và tính quãng đường di chuyển.",
      cards: [
        ["⌖", "Vị trí", "Xác định vị trí khi được cấp quyền."],
        ["⇢", "Quãng đường", "Tính khoảng cách di chuyển."],
        ["⌘", "Bản đồ", "Tích hợp dịch vụ bản đồ."]
      ]
    },

    infor: {
      overline: "CONTACTS & LINKS",
      title: "Infor",
      lead: "Quản lý danh bạ và các liên kết Zalo, Facebook cùng những đường dẫn cá nhân.",
      cards: [
        ["♙", "Danh bạ", "Tên, số điện thoại, email và mạng xã hội."],
        ["↗", "Liên kết", "Lưu và mở các đường dẫn thường dùng."],
        ["⌕", "Tìm kiếm", "Tra cứu nhanh thông tin liên hệ."]
      ]
    }
  };

  const page = content[pageId] || {
    overline: "SMARTBOOK",
    title: "Smartbook",
    lead: "Trang này chưa có nội dung.",
    cards: []
  };

  return `
    <p class="page-overline">${page.overline}</p>
    <h1 class="page-title">${page.title}</h1>
    <p class="page-lead">${page.lead}</p>

    <div class="content-grid">
      ${page.cards.map(card => `
        <section class="info-card">
          <div class="info-card-icon">${card[0]}</div>
          <h3>${card[1]}</h3>
          <p>${card[2]}</p>
        </section>
      `).join("")}
    </div>
  `;
}


/* 3. HÀM TẠO TRANG MỤC LỤC RIÊNG CHO MOBILE VÀ PC */
function getTableOfContentsMarkup() {
  const profile = state.userProfile;

  const ROOT_ADMIN_UID = "RNDw6EjxJWWruUSWYspzO4AVRG62";

  const isRootAdmin =
    profile?.uid === ROOT_ADMIN_UID &&
    profile?.role === "admin" &&
    profile?.status === "approved";

  const accessiblePages = isRootAdmin
    ? pages
    : pages.filter(page =>
        page.id !== "admin" &&
        profile?.role === "user" &&
        profile?.status === "approved" &&
        profile?.permissions?.[page.id] === true
      );

  const tocPages = accessiblePages.filter(
    page => page.id !== "toc"
  );

  return `
    <p class="page-overline">EXPLORE YOUR BOOK</p>
    <h1 class="page-title">Mục lục Smartbook</h1>
    <p class="page-lead">Chọn một mục để mở trực tiếp trang tương ứng.</p>

    <div class="toc-grid">
      ${tocPages.map((page, index) => `
        <button class="toc-item" type="button" data-page="${page.id}">
          <span class="toc-number">${String(index + 1).padStart(2, "0")}</span>
          <span>
            <span class="toc-label">${page.label}</span>
            <span class="toc-hint">${page.hint}</span>
          </span>
        </button>
      `).join("")}
    </div>
  `;
}


/* =====================================================
   BỘ ĐIỀU HƯỚNG SMARTBOOK
===================================================== */

const navigation = createNavigation({
  pages,
  state,
  elements,
  showToast,
  getPageMarkup,
  getTableOfContentsMarkup
});


/* 7. HÀM HIỂN THỊ TOAST THÔNG BÁO DÙNG CHUNG */
function showToast(message, type = "info", title = "") {
  const titles = { success: "Thành công", warning: "Cảnh báo", error: "Có lỗi", info: "Thông báo" };
  const toast = document.createElement("div");
  toast.className = `toast ${type}`;
  const strong = document.createElement("strong");
  strong.textContent = title || titles[type] || titles.info;
  const text = document.createElement("span");
  text.textContent = message;
  const body = document.createElement("div");
  body.append(strong, text);
  toast.append(body);
  elements.toastRegion.append(toast);
  window.setTimeout(() => toast.remove(), 3500);
}

/* 8. HÀM MỞ / ĐÓNG MODAL ĐĂNG NHẬP VÀ ĐĂNG KÝ */
function openAuthModal(mode = "login") {
  state.authMode = mode;
  updateAuthModal();
  elements.authModal.classList.remove("is-hidden");
}
function closeAuthModal() {
  elements.authModal.classList.add("is-hidden");
  elements.authForm.reset();
}

/* 9. HÀM CẬP NHẬT NỘI DUNG MODAL THEO CHẾ ĐỘ */
function updateAuthModal() {
  const isRegister = state.authMode === "register";
  elements.authTitle.textContent = isRegister ? "Đăng ký tài khoản" : "Đăng nhập";
  elements.authSubmit.textContent = isRegister ? "Đăng ký" : "Đăng nhập";
  elements.confirmPasswordWrap.classList.toggle("is-hidden", !isRegister);
  document.getElementById("auth-confirm-password").required = isRegister;
  document.getElementById("auth-password").autocomplete = isRegister ? "new-password" : "current-password";
  elements.authSwitchText.innerHTML = isRegister
    ? 'Đã có tài khoản? <button id="switch-auth-mode-btn" type="button">Đăng nhập</button>'
    : 'Chưa có tài khoản? <button id="switch-auth-mode-btn" type="button">Đăng ký</button>';
  document.getElementById("switch-auth-mode-btn").addEventListener("click", () => {
    openAuthModal(isRegister ? "login" : "register");
  });
}

/* 10. XỬ LÝ ĐĂNG NHẬP VÀ ĐĂNG KÝ FIREBASE */

async function handleAuthSubmit(event) {
  event.preventDefault();

  const formData = new FormData(elements.authForm);

  const email = String(formData.get("email") || "").trim();
  const password = String(formData.get("password") || "");
  const confirmPassword = String(formData.get("confirmPassword") || "");

  if (!email || !password) {
    showToast("Vui lòng nhập email và mật khẩu.", "warning");
    return;
  }

  if (state.authMode === "register" && password !== confirmPassword) {
    showToast("Mật khẩu nhập lại không khớp.", "warning");
    return;
  }

  try {
    elements.authSubmit.disabled = true;
    elements.authSubmit.textContent = "Đang xử lý...";

    let credential;

    if (state.authMode === "register") {
  isRegistering = true;
  credential = await createUserWithEmailAndPassword(
    auth,
    email,
    password
  );
}
 else {
      credential = await signInWithEmailAndPassword(
        auth,
        email,
        password
      );
    }

    const user = credential.user;

// Nếu là đăng ký: tạo hồ sơ Firestore qua Worker.
if (state.authMode === "register") {
  const profileResult = await registerUserProfile(user);
  
  showToast(
    "Đăng ký thành công! Tài khoản đang chờ quản trị viên duyệt.",
    "success"
  );

  await signOut(auth);
  closeAuthModal();
  return;
}

// Nếu là đăng nhập.
showToast(
  "Đăng nhập thành công!",
  "success"
);

closeAuthModal();

    } catch (error) {
    console.error("Firebase Auth Error:", error);

    const messages = {
      "auth/email-already-in-use": "Email này đã được đăng ký.",
      "auth/invalid-email": "Địa chỉ email không hợp lệ.",
      "auth/weak-password": "Mật khẩu cần có ít nhất 6 ký tự.",
      "auth/invalid-credential": "Email hoặc mật khẩu không chính xác.",
      "auth/user-disabled": "Tài khoản đã bị vô hiệu hóa.",
      "auth/too-many-requests": "Có quá nhiều lần thử. Vui lòng thử lại sau.",
      "auth/network-request-failed": "Không thể kết nối mạng. Vui lòng thử lại."
    };

    showToast(
      messages[error.code] || "Không thể xác thực tài khoản. Vui lòng thử lại.",
      "error"
    );

  } finally {
    isRegistering = false;
    elements.authSubmit.disabled = false;
    updateAuthModal();
  }
}



/* =========================================================
   13. GẮN SỰ KIỆN MODAL VÀ SECURITY CENTER
   ========================================================= */
function bindModalEvents() {
  // Mở modal đăng nhập và đăng ký.
  document.getElementById("open-login-btn")
    .addEventListener("click", () => openAuthModal("login"));

  document.getElementById("open-register-btn")
    .addEventListener("click", () => openAuthModal("register"));

  document.getElementById("close-auth-modal-btn")
    .addEventListener("click", closeAuthModal);

  elements.authModal.addEventListener("click", event => {
    if (event.target === elements.authModal) closeAuthModal();
  });

  // Đóng modal dùng chung.
  document.getElementById("close-global-modal-btn")
    .addEventListener("click", closeGlobalModal);

  document.getElementById("global-modal").addEventListener("click", event => {
    if (event.target.id === "global-modal") closeGlobalModal();
  });

  // Mở Trung tâm bảo mật.
  document.getElementById("open-security-center-btn")
    ?.addEventListener("click", openSecurityCenter);

// Mở biểu mẫu khôi phục và đổi mật khẩu két.
document.addEventListener("click", (event) => {
  const button = event.target.closest(
    '[data-security-action="password"]'
  );

  if (!button) return;

  const uid = auth.currentUser?.uid;

  if (!uid) {
    showToast("Vui lòng đăng nhập lại.", "error");
    return;
  }

  showResetVaultPasswordForm(uid);
});


  // Xử lý biểu mẫu đăng nhập và đăng ký.
  elements.authForm.addEventListener("submit", handleAuthSubmit);
}

/* Đóng modal dùng chung. */
function closeGlobalModal() {
  document.getElementById("global-modal").classList.add("is-hidden");
}

/* Hiển thị giao diện Trung tâm bảo mật. */
/* =========================================================
   TRUNG TÂM BẢO MẬT
   Hiển thị trạng thái két và xử lý các thao tác bảo mật.
   ========================================================= */

async function openSecurityCenter() {
  const modal = document.getElementById("global-modal");
  const content = document.getElementById("global-modal-content");

  if (!state.userProfile) {
    showToast("Không tìm thấy thông tin tài khoản.", "warning");
    return;
  }

  const uid = auth.currentUser?.uid;

  if (!uid) {
    showToast("Vui lòng đăng nhập lại.", "warning");
    return;
  }

  content.innerHTML = `
    <div class="security-center">
      <p class="page-overline">SMARTBOOK / SECURITY</p>
      <h2>Trung tâm bảo mật</h2>
      <p class="security-description">
        Quản lý két bảo mật và các thiết bị được tin cậy.
      </p>

      <div class="security-status-card">
        <div class="security-status-icon">♙</div>
        <div>
          <strong>Két bảo mật</strong>
          <p id="security-vault-status">Đang kiểm tra...</p>
        </div>
        <span class="security-status-badge" id="security-vault-badge">
          ...
        </span>
      </div>

      <div class="security-menu">
        <button type="button" class="security-menu-item"
          data-security-action="create-vault">
          <span>＋</span>
          <span>
            <strong>Tạo két bảo mật</strong>
            <small>Thiết lập Master Key và Recovery Key</small>
          </span>
          <span>›</span>
        </button>

        <button type="button" class="security-menu-item"
          data-security-action="devices">
          <span>▣</span>
          <span>
            <strong>Thiết bị tin cậy</strong>
            <small>Quản lý thiết bị đăng nhập</small>
          </span>
          <span>›</span>
        </button>

        <button
  class="security-menu-item"
  type="button"
  data-security-action="password"
>
  <span>🔑</span>
  <span>
    <strong>Đổi mật khẩu két</strong>
    <small>Khôi phục bằng Recovery Key</small>
  </span>
</button>

        <button type="button" class="security-menu-item"
          data-security-action="recovery">
          <span>⌑</span>
          <span>
            <strong>Recovery Key</strong>
            <small>Quản lý phương thức khôi phục</small>
          </span>
          <span>›</span>
        </button>
      </div>

      <p class="security-footer">
        Dữ liệu riêng tư được mã hóa và giải mã trên thiết bị của bạn.
      </p>
    </div>
  `;

  modal.classList.remove("is-hidden");

  // Gắn sự kiện cho các mục trong Trung tâm bảo mật.
 
content.querySelectorAll("[data-security-action]").forEach(button => {
  button.addEventListener("click", async () => {
    const action = button.dataset.securityAction;

    // Tạo két bảo mật.
    if (action === "create-vault") {
      await showCreateVaultForm(uid);
      return;
    }

    // Đổi mật khẩu két bằng Recovery Key.
    if (action === "password") {
      const exists = await hasSavedVault({ uid });

      if (!exists) {
        showToast(
          "Tài khoản chưa có két bảo mật.",
          "warning"
        );
        return;
      }

      showResetVaultPasswordForm(uid);
      return;
    }

    // Các chức năng chưa triển khai.
    showToast(
      "Chức năng này sẽ được triển khai ở bước tiếp theo.",
      "info"
    );
  });
});

  // Kiểm tra két đã được tạo trên Firestore hay chưa.
  try {
    const exists = await hasSavedVault({ uid });

    const status = content.querySelector("#security-vault-status");
    const badge = content.querySelector("#security-vault-badge");

    if (status && badge) {
      status.textContent = exists ? "Đã thiết lập" : "Chưa thiết lập";
      badge.textContent = exists ? "Đã tạo" : "Chưa tạo";
    }
  } catch (error) {
    console.error("Lỗi kiểm tra két:", error);
    showToast("Không thể kiểm tra trạng thái két bảo mật.", "warning");
  }
}


/* =========================================================
   SMARTBOOK - TẠO KÉT BẢO MẬT
   Quy trình:
   1. Nhập và xác nhận mật khẩu két.
   2. Tạo Master Key và Recovery Key.
   3. Lưu Envelope lên Firestore.
   4. Hiển thị Recovery Key để sao lưu.
   5. Yêu cầu xác nhận đã lưu và nhập lại Recovery Key.
   6. Chỉ hoàn tất khi xác minh chính xác.
   ========================================================= */

async function showCreateVaultForm(uid, onComplete = null) {
  const content = document.getElementById("global-modal-content");

  if (!content) {
    console.error("Không tìm thấy global-modal-content.");
    return;
  }

  // Kiểm tra két hiện tại trước khi hiển thị biểu mẫu.
  try {
    if (await hasSavedVault({ uid })) {
      showToast("Tài khoản đã có két bảo mật.", "info");
      return;
    }
  } catch (error) {
    console.error("Lỗi kiểm tra két:", error);
    showToast("Không thể kiểm tra dữ liệu két.", "warning");
    return;
  }

  // Hiển thị giao diện tạo két.
  content.innerHTML = `
    <div class="security-center vault-setup">

      <div class="vault-setup-heading">
        <div class="vault-setup-icon">
          <span>🔐</span>
        </div>

        <p class="page-overline">SMARTBOOK / SECURITY CENTER</p>
        <h2>Thiết lập két bảo mật</h2>

        <p class="security-description">
          Tạo một lớp bảo vệ độc lập cho dữ liệu cá nhân.
          Mật khẩu két không phải mật khẩu đăng nhập Smartbook.
        </p>
      </div>

      <div class="vault-security-notice">
        <span class="vault-notice-icon">🛡️</span>
        <div>
          <strong>Bảo vệ bằng mã hóa đầu cuối</strong>
          <p>
            Master Key được tạo trên thiết bị.
            Smartbook không lưu Master Key hoặc Recovery Key
            ở dạng văn bản thuần.
          </p>
        </div>
      </div>

      <form id="create-vault-form" class="vault-create-form">

        <div class="vault-form-field">
          <label for="vault-password">
            Mật khẩu bảo vệ két
          </label>

          <input
            id="vault-password"
            type="password"
            minlength="12"
            maxlength="1024"
            autocomplete="new-password"
            placeholder="Nhập mật khẩu tối thiểu 12 ký tự"
            required
          />

          <small>
            Nên sử dụng mật khẩu dài, riêng biệt và khó đoán.
          </small>
        </div>

        <div class="vault-form-field">
          <label for="vault-password-confirm">
            Xác nhận mật khẩu
          </label>

          <input
            id="vault-password-confirm"
            type="password"
            minlength="12"
            maxlength="1024"
            autocomplete="new-password"
            placeholder="Nhập lại mật khẩu"
            required
          />
        </div>

        <div class="vault-create-warning">
          <strong>⚠️ Lưu ý quan trọng</strong>
          <p>
            Recovery Key là phương thức khôi phục độc lập.
            Hãy lưu nó ở nơi an toàn. Nếu mất Recovery Key
            và quên mật khẩu, bạn có thể mất quyền truy cập
            dữ liệu được mã hóa.
          </p>
        </div>

        <button
          type="submit"
          id="vault-create-submit"
          class="vault-primary-button"
        >
          <span>🔐</span>
          Tạo két bảo mật
        </button>

            </form>

      <!-- KHU VỰC THÔNG BÁO TIẾN TRÌNH -->
      <div
        id="vault-create-progress"
        class="vault-create-progress"
        hidden
        aria-live="polite"
      >
        <span class="vault-loading-spinner"></span>
        <div>
          <strong>Đang thiết lập két bảo mật...</strong>
          <p>Vui lòng chờ trong giây lát, không đóng cửa sổ này.</p>
        </div>
      </div>

      <!-- KHU VỰC HIỂN THỊ KẾT QUẢ -->
      <div id="vault-create-result"></div>

    </div>
  `;

  // Mở modal thiết lập Vault.
  const modal = document.getElementById("global-modal");

  if (!modal) {
    console.error("Không tìm thấy global-modal.");
    return;
  }

  modal.classList.remove("is-hidden");

  const form = content.querySelector("#create-vault-form");

  // Xử lý tạo két khi người dùng gửi biểu mẫu.
  form.addEventListener("submit", async event => {
    event.preventDefault();

    const password =
      content.querySelector("#vault-password").value;

    const confirmPassword =
      content.querySelector("#vault-password-confirm").value;

        const submitButton =
      content.querySelector("#vault-create-submit");

    const result =
      content.querySelector("#vault-create-result");

    const progress =
      content.querySelector("#vault-create-progress");

    // Kiểm tra độ dài mật khẩu Vault.
if (password.length < 12) {
  showToast(
    "Mật khẩu két phải có ít nhất 12 ký tự.",
    "warning"
  );
  return;
}

    if (password !== confirmPassword) {
      showToast("Hai mật khẩu không khớp.", "warning");
      return;
    }

        // Khóa nút gửi và hiển thị tiến trình bên dưới biểu mẫu.
    submitButton.disabled = true;
    submitButton.textContent = "Đang tạo két...";

    progress.hidden = false;

    // Đưa thông báo tiến trình vào vùng dễ nhìn.
    progress.scrollIntoView({
      behavior: "smooth",
      block: "center"
    });

    try {
      // Tạo Master Key, Recovery Key và lưu Envelope.
      const response = await createAndSaveVault({
        uid,
        password
      });

      if (
        !response ||
        !response.success ||
        typeof response.recoveryKey !== "string" ||
        !response.recoveryKey
      ) {
        throw new Error(
          "Không nhận được Recovery Key hợp lệ."
        );
      }

            // Xóa mật khẩu khỏi các trường nhập.
      form.reset();

      // Ẩn hoàn toàn biểu mẫu và nút tạo két.
      form.hidden = true;

      // Tắt thông báo đang xử lý.
      progress.hidden = true;

      // Không giữ nút tạo két ở trạng thái xoay.
      submitButton.disabled = true;
      submitButton.textContent = "Đã tạo két";

      // Không lưu Recovery Key vào bộ nhớ lưu trữ trình duyệt.
      // Chỉ giữ trong bộ nhớ của hàm để hiển thị và xác minh.
      const recoveryKey = response.recoveryKey;

      // Hiển thị Recovery Key và bước xác minh.
      result.innerHTML = `
        <section class="vault-recovery-panel">

          <div class="vault-recovery-heading">
            <div class="vault-recovery-icon">🔑</div>
            <div>
              <span class="vault-step-label">
                BƯỚC 2 / SAO LƯU KHÓA
              </span>
              <h3>Két đã được tạo thành công!</h3>
              <p>
                Hãy sao chép Recovery Key và lưu ở nơi an toàn
                trước khi tiếp tục.
              </p>
            </div>
          </div>

          <div class="vault-recovery-alert">
            <strong>Đây là lần duy nhất Recovery Key được hiển thị.</strong>
            <p>
              Smartbook chỉ lưu Recovery Envelope đã mã hóa.
              Không thể xem lại Recovery Key gốc sau khi rời màn hình này.
            </p>
          </div>

          <label class="vault-recovery-label">
            Recovery Key của bạn
          </label>

          <textarea
            id="vault-recovery-key"
            class="vault-recovery-textarea"
            readonly
            spellcheck="false"
            autocomplete="off"
          ></textarea>

          <button
            type="button"
            id="vault-copy-recovery"
            class="vault-copy-button"
          >
            <span>📋</span>
            Sao chép Recovery Key
          </button>

          <div class="vault-save-instructions">
            <strong>Gợi ý nơi lưu an toàn</strong>
            <ul>
              <li>Trình quản lý mật khẩu đáng tin cậy.</li>
              <li>Bản lưu ngoại tuyến được bảo vệ.</li>
              <li>Thiết bị lưu trữ cá nhân an toàn.</li>
            </ul>
            <p>
              Không gửi Recovery Key qua tin nhắn hoặc
              chia sẻ với người khác.
            </p>
          </div>

          <div class="vault-verify-section">
            <div class="vault-verify-title">
              <span>✓</span>
              <div>
                <strong>Xác minh đã sao lưu</strong>
                <p>
                  Đánh dấu đã lưu và nhập lại Recovery Key
                  để kiểm tra.
                </p>
              </div>
            </div>

            <label class="vault-confirm-checkbox">
              <input
                type="checkbox"
                id="vault-recovery-saved"
              />
              <span>
                Tôi đã sao chép và lưu Recovery Key
                ở nơi an toàn.
              </span>
            </label>

            <label
              for="vault-recovery-confirm"
              class="vault-recovery-label"
            >
              Nhập lại Recovery Key để xác minh
            </label>

            <textarea
              id="vault-recovery-confirm"
              class="vault-recovery-textarea vault-recovery-confirm-input"
              rows="3"
              spellcheck="false"
              autocomplete="off"
              placeholder="Dán Recovery Key đã lưu vào đây..."
            ></textarea>

            <p
              id="vault-recovery-verify-message"
              class="vault-verify-message"
            >
              Chưa xác minh Recovery Key.
            </p>

            <button
              type="button"
              id="vault-finish-setup"
              class="vault-primary-button"
              disabled
            >
              Xác nhận hoàn tất
            </button>
          </div>

        </section>
      `;

      const recoveryInput =
        result.querySelector("#vault-recovery-key");

      const copyButton =
        result.querySelector("#vault-copy-recovery");

      const savedCheckbox =
        result.querySelector("#vault-recovery-saved");

      const confirmInput =
        result.querySelector("#vault-recovery-confirm");

      const verifyMessage =
        result.querySelector("#vault-recovery-verify-message");

      const finishButton =
        result.querySelector("#vault-finish-setup");

      recoveryInput.value = recoveryKey;
      // Đưa người dùng xuống khu vực Recovery Key.
      result.scrollIntoView({
        behavior: "smooth",
        block: "start"
      });

      // Sao chép Recovery Key.
      copyButton.addEventListener("click", async () => {
        try {
          if (navigator.clipboard?.writeText) {
            await navigator.clipboard.writeText(recoveryKey);
            showToast(
              "Đã sao chép Recovery Key.",
              "success"
            );
          } else {
            recoveryInput.focus();
            recoveryInput.select();

            showToast(
              "Trình duyệt không hỗ trợ sao chép tự động. Hãy nhấn Ctrl+C.",
              "info"
            );
          }
        } catch (error) {
          recoveryInput.focus();
          recoveryInput.select();

          showToast(
            "Hãy nhấn Ctrl+C để sao chép Recovery Key.",
            "info"
          );
        }
      });

      // Kiểm tra người dùng đã lưu và nhập đúng Recovery Key.
      function verifyRecoveryKey() {
        const saved = savedCheckbox.checked;

        const enteredKey = confirmInput.value.trim();

        const matched =
          enteredKey.length > 0 &&
          enteredKey === recoveryKey;

        if (!saved) {
          verifyMessage.textContent =
            "Bạn cần xác nhận đã lưu Recovery Key.";

          verifyMessage.className =
            "vault-verify-message is-warning";

          finishButton.disabled = true;
          return false;
        }

        if (!enteredKey) {
          verifyMessage.textContent =
            "Vui lòng nhập lại Recovery Key.";

          verifyMessage.className =
            "vault-verify-message is-warning";

          finishButton.disabled = true;
          return false;
        }

        if (!matched) {
          verifyMessage.textContent =
            "Recovery Key chưa chính xác. Hãy kiểm tra lại.";

          verifyMessage.className =
            "vault-verify-message is-error";

          finishButton.disabled = true;
          return false;
        }

        verifyMessage.textContent =
          "Recovery Key chính xác. Bạn đã hoàn thành sao lưu.";

        verifyMessage.className =
          "vault-verify-message is-success";

        finishButton.disabled = false;
        return true;
      }

      savedCheckbox.addEventListener(
        "change",
        verifyRecoveryKey
      );

      confirmInput.addEventListener(
        "input",
        verifyRecoveryKey
      );

      // Hoàn tất sau khi xác minh Recovery Key.
      finishButton.addEventListener("click", () => {
        if (!verifyRecoveryKey()) {
          return;
        }

        result.innerHTML = `
          <div class="vault-complete-panel">
            <div class="vault-complete-icon">✓</div>

            <h3>Két bảo mật đã sẵn sàng!</h3>

            <p>
              Két đã được tạo, Recovery Key đã được xác minh
              và bạn có thể bắt đầu sử dụng.
            </p>

            <div class="vault-complete-details">
              <span>Trạng thái</span>
              <strong>Đã thiết lập</strong>
            </div>

            <div class="vault-complete-details">
              <span>Vault ID</span>
              <code>${String(response.vaultId).replace(/[&<>"']/g, char => ({
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#39;"
              })[char])}</code>
            </div>

            <p class="vault-complete-note">
              Hãy giữ Recovery Key ở nơi an toàn.
              Smartbook không thể khôi phục bản gốc
              nếu bạn làm mất khóa này.
            </p>
          </div>
        `;

        const status =
          document.getElementById("security-vault-status");

        const badge =
          document.getElementById("security-vault-badge");

        if (status) status.textContent = "Đã thiết lập";
        if (badge) badge.textContent = "Đã tạo";

        showToast(
          "Đã xác minh Recovery Key. Két sẵn sàng sử dụng.",
          "success"
        );

// Chỉ gọi callback khi người dùng đã xác nhận Recovery Key.
if (typeof onComplete === "function") {
  onComplete();
}

      });

      // Cập nhật trạng thái ngay sau khi tạo.
      const status =
        document.getElementById("security-vault-status");

      const badge =
        document.getElementById("security-vault-badge");

      if (status) status.textContent = "Chờ sao lưu Recovery Key";
      if (badge) badge.textContent = "Chờ xác minh";

      showToast(
        "Két đã tạo. Hãy sao lưu Recovery Key.",
        "success"
      );

    } catch (error) {
      console.error("Lỗi tạo két:", error);

      showToast(
        error.message || "Không thể tạo két bảo mật.",
        "warning"
      );

            // Tắt tiến trình khi xảy ra lỗi.
      progress.hidden = true;

      // Cho phép người dùng thử lại.
      submitButton.disabled = false;
      submitButton.textContent = "🔐 Tạo két bảo mật";
    }
  });
}




/* 14. KHỞI TẠO GIAO DIỆN ỨNG DỤNG SAU KHI ĐĂNG NHẬP THÀNH CÔNG */

function startApp(
  displayName = "Smartbook User",
  profile = state.userProfile
) {
  const ROOT_ADMIN_UID = "RNDw6EjxJWWruUSWYspzO4AVRG62";

  const isRootAdmin =
    profile?.uid === ROOT_ADMIN_UID &&
    profile?.role === "admin" &&
    profile?.status === "approved";

  const accessiblePages = isRootAdmin
    ? pages
    : pages.filter(page =>
        page.id !== "admin" &&
        profile?.role === "user" &&
        profile?.status === "approved" &&
        profile?.permissions?.[page.id] === true
      );

  if (accessiblePages.length === 0) {
    elements.app.classList.add("is-hidden");
    elements.cover.classList.remove("is-hidden");

    showToast(
      "Tài khoản chưa được Admin cấp quyền truy cập trang nào.",
      "warning"
    );

    return;
  }

  elements.cover.classList.add("is-hidden");
  elements.app.classList.remove("is-hidden");

  document.getElementById("header-user-name").textContent =
    displayName;

  document.getElementById("header-avatar").textContent =
    displayName.trim().slice(0, 1).toUpperCase() || "S";

   // Khởi động Presence ở cấp toàn ứng dụng.
  // Chỉ tài khoản được phép dùng Chat mới tham gia Presence.
//  smartbookPresenceStopper?.();
//  smartbookPresenceStopper = null;

  const currentUser = auth.currentUser;

  const canUseChat =
    profile?.role === "admin" ||
    profile?.permissions?.chat === true;

  // Theo dõi tin nhắn chưa đọc trên toàn ứng dụng.
  if (
    currentUser &&
    currentUser.uid === profile?.uid &&
    canUseChat &&
    !smartbookChatUnreadStopper
  ) {
    smartbookChatUnreadStopper = startChatUnreadTracker({
      db,
      user: currentUser,

      onCount: count => {
        navigation.setChatBadgeCount(count);
      }
    });
  }

  if (
  currentUser &&
  currentUser.uid === profile?.uid &&
  canUseChat &&
  !smartbookPresenceStopper
) {
  smartbookPresenceStopper = startChatPresence({
    rtdb,
    uid: currentUser.uid
  });
}

  // Mở trang đầu tiên được phép truy cập.
  navigation.navigateTo(accessiblePages[0].id);
}

/* 15. KHỞI TẠO VÀ GẮN TOÀN BỘ SỰ KIỆN GIAO DIỆN */
function initSmartbook() {
  navigation.init();
  bindModalEvents();

  // Chế độ xem trước giao diện.
  const previewMode =
    new URLSearchParams(window.location.search).get("preview") === "1";

  if (previewMode) {
    startApp("Bản xem trước");
  }
}

/* 16. KHỞI CHẠY ỨNG DỤNG */
initSmartbook();
