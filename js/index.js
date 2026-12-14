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
import { createAndSaveVault, hasSavedVault, resetSavedVaultPasswordWithRecoveryKey, unlockSavedVaultWithPassword, prepareSavedVaultRecoveryKeyRotation, commitSavedVaultRecoveryKeyRotation} from "../scripts/vault-storage.js";
import { initSmartbookAI } from "./ai-assistant.js";
import { rememberVaultPassword, getRememberedVaultPassword, hasRememberedVaultPassword, forgetVaultPassword} from "../scripts/vault-remember.js";
import { onVaultLocked} from "../scripts/vault-session.js";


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

function showUnlockVaultForm(
  user,
  profile,
  checkId,
  options = {}
) {
  const allowRemembered = options.allowRemembered !== false;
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
          <h2>Security lock Smartbook</h2>
          <p>
            The account has been verified.
            Please enter the security password to unlock the data.
          </p>
        </div>

        
<form id="vault-unlock-form">

  <div class="form-group">
    <label for="vault-unlock-password">
      Vault Security Password
    </label>

    <div style="
      display:flex;
      align-items:center;
      gap:8px;
      width:100%;
    ">
      <input
        type="password"
        id="vault-unlock-password"
        name="password"
        autocomplete="current-password"
        placeholder="Vault Security Password"
        required
        autofocus
        style="flex:1;min-width:0"
      />

      <button
        type="button"
        id="vault-forget-remembered"
        style="
          display:none;
          white-space:nowrap;
          padding:10px 12px;
          border:1px solid #dc3545;
          border-radius:8px;
          background:#fff;
          color:#dc3545;
          cursor:pointer;
        "
      >
        Hủy nhớ pass
      </button>
    </div>
  </div>

  <div style="
    display:flex;
    gap:10px;
    margin-top:16px;
  ">
    <button
      type="submit"
      id="vault-unlock-submit"
      style="flex:1"
    >
      Unlock
    </button>

    <button
      type="button"
      id="vault-refresh-button"
      style="
        flex:1;
        background:#e8f3ff;
        color:#1769aa;
        border:1px solid #90c8f5;
        border-radius:10px;
        cursor:pointer;
      "
    >
      ↻ Refresh
    </button>
  </div>

  <button
    type="button"
    id="vault-forgot-password"
    class="vault-forgot-password-link"
  >
    Forgot your security password?
  </button>

</form>


        <p class="security-form-note">
          The Master Key and personal data are protected by end-to-end encryption.
        </p>
      </div>
    `;

    const form = content.querySelector("#vault-unlock-form");
    const submitButton = content.querySelector("#vault-unlock-submit");
    const forgotButton = content.querySelector("#vault-forgot-password");

	const refreshButton = content.querySelector(
  "#vault-refresh-button"
);

const forgetButton = content.querySelector(
  "#vault-forget-remembered"
);


// Kiểm tra và tự điền mật khẩu đã ghi nhớ.
(async () => {
  try {
    const rememberedPassword =
      await getRememberedVaultPassword(user.uid);

    const passwordInput = content.querySelector(
      "#vault-unlock-password"
    );

    if (rememberedPassword && passwordInput) {
      passwordInput.value = rememberedPassword;

      if (forgetButton) {
        forgetButton.style.display = "inline-block";
      }
    }

  } catch (error) {
    console.error(
      "Không thể tự điền mật khẩu Vault:",
      error
    );
  }
})();


// Hủy ghi nhớ mật khẩu.
forgetButton.addEventListener("click", async () => {
  try {
    await forgetVaultPassword(user.uid);

    forgetButton.style.display = "none";

    const passwordInput = content.querySelector(
      "#vault-unlock-password"
    );

    if (passwordInput) {
      passwordInput.value = "";
      passwordInput.focus();
    }

    showToast(
      "Đã hủy ghi nhớ mật khẩu trên thiết bị này.",
      "success"
    );

  } catch (error) {
    console.error(error);

    showToast(
      "Không thể hủy ghi nhớ mật khẩu.",
      "error"
    );
  }
});

// Refresh trạng thái Vault.
refreshButton.addEventListener("click", async () => {
  if (
    !auth.currentUser ||
    auth.currentUser.uid !== user.uid ||
    !isCurrentSession()
  ) {
    showToast(
      "Phiên đăng nhập không còn hợp lệ. Vui lòng đăng nhập lại.",
      "warning"
    );

    return;
  }

  refreshButton.disabled = true;
  refreshButton.textContent = "Đang làm mới...";

  try {
    const exists = await hasSavedVault({
      uid: user.uid
    });

    if (!isCurrentSession()) return;

    if (!exists) {
      throw new Error("Không tìm thấy Vault của tài khoản.");
    }

    showUnlockVaultForm(
      user,
      profile,
      checkId,
      { allowRemembered: false }
    );

    showToast(
      "Đã làm mới trạng thái Vault.",
      "success"
    );

  } catch (error) {
    showToast(
      error.message || "Không thể làm mới Vault.",
      "error"
    );

    refreshButton.disabled = false;
    refreshButton.textContent = "↻ Refresh";
  }
});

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

// Hỏi ghi nhớ nếu thiết bị chưa có thông tin.
const alreadyRemembered =
  await hasRememberedVaultPassword(user.uid);

if (!alreadyRemembered) {
  const shouldRemember = window.confirm(
    "Bạn có muốn ghi nhớ mật khẩu bảo mật Vault trên thiết bị này không?\n\n" +
    "Nếu đồng ý, những lần đăng nhập sau sẽ không cần nhập lại mật khẩu.\n\n" +
    "Bạn có thể hủy ghi nhớ bất cứ lúc nào."
  );

  if (shouldRemember) {
    try {
      await rememberVaultPassword(
        user.uid,
        password
      );

      showToast(
        "Đã ghi nhớ mật khẩu bảo mật trên thiết bị này.",
        "success"
      );

    } catch (rememberError) {
      console.error(
        "Lỗi ghi nhớ mật khẩu:",
        rememberError
      );

      showToast(
        "Không thể ghi nhớ mật khẩu trên thiết bị này.",
        "warning"
      );
    }
  }
}

modal.classList.add("is-hidden");

        showToast("Vault successfully unlocked.", "success");

        // Chỉ vào Smartbook sau khi Vault được mở khóa.
        startApp(
          user.email || "Smartbook User",
          profile
        );

      } catch (error) {
        console.error("Vault unlocking error:", error);

        showToast(
          error.message ||
          "Unable to unlock the Vault. Please check the password..",
          "error"
        );

        submitButton.disabled = false;
        submitButton.textContent = "Unlock and enter Smartbook";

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

  // Hiển thị form trước để luôn có giao diện dự phòng.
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
  { id: "toc", label: "Categories", icon: "▤", hint: "Các trang Smartbook" },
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
let vaultLockUnsubscribe = null;
let activeVaultLockContext = null;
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

// Bước 2: Kiểm tra tài khoản bị tạm khóa.
if (profile.status === "locked") {
  showToast(
    "TK của bạn bị tạm khóa, liên hệ với Admin",
    "warning"
  );

  await signOut(auth);
  return;
}

// Kiểm tra quyền truy cập.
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

// Đăng ký nhận sự kiện khi Vault bị khóa.
if (vaultLockUnsubscribe) {
  vaultLockUnsubscribe();
  vaultLockUnsubscribe = null;
}

activeVaultLockContext = {
  user,
  profile: state.userProfile,
  checkId
};

vaultLockUnsubscribe = onVaultLocked(({ reason }) => {
  const context = activeVaultLockContext;

  if (
    !context ||
    !auth.currentUser ||
    auth.currentUser.uid !== context.user.uid ||
    context.checkId !== authStateCheckId
  ) {
    return;
  }

  console.info(
    "Smartbook Vault locked:",
    reason
  );

  elements.app.classList.add("is-hidden");

  showUnlockVaultForm(
    context.user,
    context.profile,
    context.checkId,
    { allowRemembered: false }
  );
});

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
    
    <h1 class="page-title">Categories</h1>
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
  const titles = { success: "success", warning: "warning", error: "error", info: "info" };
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
  elements.authTitle.textContent = isRegister ? "Register an account" : "Login";
  elements.authSubmit.textContent = isRegister ? "Register" : "Login";
  elements.confirmPasswordWrap.classList.toggle("is-hidden", !isRegister);
  document.getElementById("auth-confirm-password").required = isRegister;
  document.getElementById("auth-password").autocomplete = isRegister ? "new-password" : "current-password";
  elements.authSwitchText.innerHTML = isRegister
    ? 'Already have an account? <button id="switch-auth-mode-btn" type="button">Login</button>'
    : 'Dont have an account? <button id="switch-auth-mode-btn" type="button">Register</button>';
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
    "success! The account is awaiting administrator approval..",
    "success"
  );

  await signOut(auth);
  closeAuthModal();
  return;
}

// Nếu là đăng nhập.
showToast(
  "login success!",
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

async function showRecoveryKeyRotationForm(uid) {
  const modal = document.getElementById("global-modal");
  const content = document.getElementById("global-modal-content");

  content.innerHTML = `
    <div class="security-center">
      <p class="page-overline">SMARTBOOK / RECOVERY</p>
      <h2>Thay Recovery Key</h2>
      <p class="security-description">Nhập mật khẩu bảo mật hiện tại để tạo chìa khóa dự phòng mới.</p>
      <form id="recovery-rotation-password-form" class="security-form">
        <label for="recovery-rotation-password">Mật khẩu bảo mật hiện tại</label>
        <input id="recovery-rotation-password" type="password" autocomplete="current-password" required minlength="12" />
        <button class="primary-btn" type="submit" id="recovery-rotation-prepare">Xác minh và tạo Recovery Key mới</button>
        <button class="secondary-btn" type="button" id="recovery-rotation-cancel">Quay lại</button>
      </form>
      <p class="security-footer">Recovery Key cũ vẫn có hiệu lực cho đến khi anh xác nhận đã lưu và nhập đúng khóa mới.</p>
    </div>`;

  content.querySelector("#recovery-rotation-cancel").addEventListener("click", openSecurityCenter);
  content.querySelector("#recovery-rotation-password-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const passwordInput = content.querySelector("#recovery-rotation-password");
    const submit = content.querySelector("#recovery-rotation-prepare");
    const password = passwordInput.value;
    submit.disabled = true;
    submit.textContent = "Đang xác minh...";

    try {
      const prepared = await prepareSavedVaultRecoveryKeyRotation({ uid, password });
      passwordInput.value = "";
      renderRecoveryKeyRotationConfirmation(uid, prepared);
    } catch (error) {
      console.error("Recovery Key rotation prepare failed:", error);
      showToast(error.message || "Không thể xác minh mật khẩu bảo mật.", "error");
      submit.disabled = false;
      submit.textContent = "Xác minh và tạo Recovery Key mới";
    }
  });
  modal.classList.remove("is-hidden");
}

function renderRecoveryKeyRotationConfirmation(uid, prepared) {
  const content = document.getElementById("global-modal-content");
  content.innerHTML = `
    <div class="security-center">
      <p class="page-overline">SMARTBOOK / RECOVERY</p>
      <h2>Lưu Recovery Key mới</h2>
      <p class="security-description">Sao chép và lưu khóa mới ở nơi an toàn. Khóa cũ vẫn còn hiệu lực cho đến khi xác nhận hoàn tất.</p>
      <label for="recovery-rotation-new-key">Recovery Key mới</label>
      <textarea id="recovery-rotation-new-key" readonly rows="4" style="width:100%;"></textarea>
      <button type="button" class="secondary-btn" id="recovery-rotation-copy">Sao chép Recovery Key</button>
      <label style="display:flex;gap:8px;align-items:center;margin:14px 0;"><input type="checkbox" id="recovery-rotation-saved"> Tôi đã lưu Recovery Key mới ở nơi an toàn</label>
      <label for="recovery-rotation-confirm-key">Nhập lại Recovery Key mới để xác nhận</label>
      <textarea id="recovery-rotation-confirm-key" rows="3" style="width:100%;" autocomplete="off"></textarea>
      <p id="recovery-rotation-message" class="security-footer" aria-live="polite"></p>
      <button type="button" class="primary-btn" id="recovery-rotation-confirm" disabled>Xác nhận và thay khóa cũ</button>
      <button type="button" class="secondary-btn" id="recovery-rotation-abort">Hủy</button>
    </div>`;

  const keyInput = content.querySelector("#recovery-rotation-new-key");
  const confirmInput = content.querySelector("#recovery-rotation-confirm-key");
  const saved = content.querySelector("#recovery-rotation-saved");
  const confirmButton = content.querySelector("#recovery-rotation-confirm");
  const message = content.querySelector("#recovery-rotation-message");
  keyInput.value = prepared.recoveryKey;

  content.querySelector("#recovery-rotation-copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(prepared.recoveryKey);
      showToast("Đã sao chép Recovery Key mới.", "success");
    } catch {
      keyInput.focus(); keyInput.select();
      showToast("Không thể tự sao chép. Anh hãy sao chép khóa đang hiển thị.", "warning");
    }
  });

  const validate = () => {
    confirmButton.disabled = !(saved.checked && confirmInput.value.trim() === prepared.recoveryKey);
    message.textContent = confirmButton.disabled
      ? "Đánh dấu đã lưu và nhập chính xác Recovery Key mới."
      : "Recovery Key đã khớp. Có thể hoàn tất thay khóa.";
  };
  saved.addEventListener("change", validate);
  confirmInput.addEventListener("input", validate);

  content.querySelector("#recovery-rotation-abort").addEventListener("click", () => {
    prepared.recoveryKey = "";
    prepared.recoveryEnvelope = null;
    openSecurityCenter();
  });

  confirmButton.addEventListener("click", async () => {
    if (confirmButton.disabled) return;
    confirmButton.disabled = true;
    confirmButton.textContent = "Đang cập nhật...";
    try {
      await commitSavedVaultRecoveryKeyRotation(prepared);
      prepared.recoveryKey = "";
      prepared.recoveryEnvelope = null;
      keyInput.value = "";
      confirmInput.value = "";
      showToast("Đã thay Recovery Key thành công. Hãy giữ khóa mới an toàn.", "success");
      openSecurityCenter();
    } catch (error) {
      console.error("Recovery Key rotation commit failed:", error);
      showToast(error.message || "Không thể cập nhật Recovery Key.", "error");
      confirmButton.disabled = false;
      confirmButton.textContent = "Thử cập nhật lại";
    }
  });
}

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
      <h2>Security Center</h2>
      <p class="security-description">
        Manage secure vaults and trusted devices.
      </p>

      <div class="security-status-card">
        <div class="security-status-icon">♙</div>
        <div>
          <strong>Security safe</strong>
          <p id="security-vault-status">Checking...</p>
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
            <strong>Create a secure vault</strong>
            <small>Setting up a Master Key and Recovery Key</small>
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
    <strong>Change safe combination</strong>
    <small>Restore using a Recovery Key</small>
  </span>
</button>

        <button type="button" class="security-menu-item"
          data-security-action="recovery">
          <span>⌑</span>
          <span>
            <strong>Recovery Key</strong>
            <small>Manage recovery methods</small>
          </span>
          <span>›</span>
        </button>
      </div>

      <p class="security-footer">
        Private data is encrypted and decrypted on your device.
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
          "The account does not yet have a security vault.",
          "warning"
        );
        return;
      }

      showResetVaultPasswordForm(uid);
      return;
    }

    // Thay Recovery Key khi người dùng còn mật khẩu hiện tại.
    if (action === "recovery") {
      const exists = await hasSavedVault({ uid });
      if (!exists) {
        showToast("Tài khoản chưa có két bảo mật.", "warning");
        return;
      }
      await showRecoveryKeyRotationForm(uid);
      return;
    }

    showToast("Thao tác chưa được hỗ trợ.", "info");
  });
});

  // Kiểm tra két đã được tạo trên Firestore hay chưa.
  try {
    const exists = await hasSavedVault({ uid });

    const status = content.querySelector("#security-vault-status");
    const badge = content.querySelector("#security-vault-badge");

    if (status && badge) {
      status.textContent = exists ? "Established" : "Not yet set up";
      badge.textContent = exists ? "Created" : "Not yet created";
    }
  } catch (error) {
    console.error("Safe check error:", error);
    showToast("Unable to check the status of the security safe.", "warning");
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
    console.error("global-modal-content not found.");
    return;
  }

  // Kiểm tra két hiện tại trước khi hiển thị biểu mẫu.
  try {
    if (await hasSavedVault({ uid })) {
      showToast("The account already has a security vault.", "info");
      return;
    }
  } catch (error) {
    console.error("Safe check error:", error);
    showToast("Unable to check safe data.", "warning");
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
        <h2>Set up a security safe</h2>

        <p class="security-description">
          Create an independent layer of protection for personal data.
          The safe password is not the same as the Smartbook login password.
        </p>
      </div>

      <div class="vault-security-notice">
        <span class="vault-notice-icon">🛡️</span>
        <div>
          <strong>Protection via end-to-end encryption</strong>
          <p>
           The Master Key is created on the device.
            Smartbook does not store the Master Key or Recovery Key
in plain text.
          </p>
        </div>
      </div>

      <form id="create-vault-form" class="vault-create-form">

        <div class="vault-form-field">
          <label for="vault-password">
            Safe password
          </label>

          <input
            id="vault-password"
            type="password"
            minlength="12"
            maxlength="1024"
            autocomplete="new-password"
            placeholder="Enter a password with at least 12 characters"
            required
          />

          <small>
            You should use long, unique, and hard-to-guess passwords.
          </small>
        </div>

        <div class="vault-form-field">
          <label for="vault-password-confirm">
            Confirm password
          </label>

          <input
            id="vault-password-confirm"
            type="password"
            minlength="12"
            maxlength="1024"
            autocomplete="new-password"
            placeholder="Confirm password"
            required
          />
        </div>

        <div class="vault-create-warning">
          <strong>⚠️ Important note</strong>
          <p>
            A Recovery Key is an independent recovery method. 
Keep it in a safe place. If you lose your Recovery Key
and forget your password, you may lose access
to your encrypted data.
          </p>
        </div>

        <button
          type="submit"
          id="vault-create-submit"
          class="vault-primary-button"
        >
          <span>🔐</span>
          Create a secure vault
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
          <strong>Setting up the secure vault...</strong>
          <p>Please wait a moment; do not close this window.</p>
        </div>
      </div>

      <!-- KHU VỰC HIỂN THỊ KẾT QUẢ -->
      <div id="vault-create-result"></div>

    </div>
  `;

  // Mở modal thiết lập Vault.
  const modal = document.getElementById("global-modal");

  if (!modal) {
    console.error("global-modal not found.");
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
    "The safe password must be at least 12 characters long.",
    "warning"
  );
  return;
}

    if (password !== confirmPassword) {
      showToast("The two passwords do not match.", "warning");
      return;
    }

        // Khóa nút gửi và hiển thị tiến trình bên dưới biểu mẫu.
    submitButton.disabled = true;
    submitButton.textContent = "Creating vault...";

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
          "Did not receive a valid Recovery Key."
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
      submitButton.textContent = "Safe created";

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
                STEP 2 / BACK UP KEY
              </span>
              <h3>The vault has been successfully created!</h3>
              <p>
                Please copy the Recovery Key and store it in a safe place
                 before continuing.
              </p>
            </div>
          </div>

          <div class="vault-recovery-alert">
            <strong>This is the only time the Recovery Key will be displayed.</strong>
            <p>
              Smartbook only stores the encrypted Recovery Envelope. 
The original Recovery Key cannot be viewed again after leaving this screen
            </p>
          </div>

          <label class="vault-recovery-label">
            Your Recovery Key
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
            Copy Recovery Key
          </button>

          <div class="vault-save-instructions">
            <strong>Suggestions for safe places to stay</strong>
            <ul>
              <li>Reliable password manager.</li>
              <li>Protected offline copy.</li>
              <li>Secure personal storage device.</li>
            </ul>
            <p>
              Do not send your Recovery Key via text message or
              share it with others.
            </p>
          </div>

          <div class="vault-verify-section">
            <div class="vault-verify-title">
              <span>✓</span>
              <div>
                <strong>Backup verified</strong>
                <p>
                  Locate your saved Recovery Key and re-enter it
                  to verify.
                </p>
              </div>
            </div>

            <label class="vault-confirm-checkbox">
              <input
                type="checkbox"
                id="vault-recovery-saved"
              />
              <span>
                I have copied and saved the Recovery Key
                in a safe place.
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
              placeholder="Paste the saved Recovery Key here..."
            ></textarea>

            <p
              id="vault-recovery-verify-message"
              class="vault-verify-message"
            >
              Recovery Key not verified.
            </p>

            <button
              type="button"
              id="vault-finish-setup"
              class="vault-primary-button"
              disabled
            >
              Confirmation of completion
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
              "Recovery Key copied.",
              "success"
            );
          } else {
            recoveryInput.focus();
            recoveryInput.select();

            showToast(
              "Your browser does not support automatic copying. Please press Ctrl+C.",
              "info"
            );
          }
        } catch (error) {
          recoveryInput.focus();
          recoveryInput.select();

          showToast(
            "Press Ctrl+C to copy the Recovery Key.",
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
            "You need to confirm that you have saved your Recovery Key..";

          verifyMessage.className =
            "vault-verify-message is-warning";

          finishButton.disabled = true;
          return false;
        }

        if (!enteredKey) {
          verifyMessage.textContent =
            "Please re-enter the Recovery Key.";

          verifyMessage.className =
            "vault-verify-message is-warning";

          finishButton.disabled = true;
          return false;
        }

        if (!matched) {
          verifyMessage.textContent =
            "The Recovery Key is incorrect. Please check it again.";

          verifyMessage.className =
            "vault-verify-message is-error";

          finishButton.disabled = true;
          return false;
        }

        verifyMessage.textContent =
          "Recovery Key is correct. You have completed the backup..";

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

            <h3>The security safe is ready!</h3>

            <p>
              The vault has been created, the Recovery Key has been verified,
              and you can now begin using it.
            </p>

            <div class="vault-complete-details">
              <span>Status</span>
              <strong>Established</strong>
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
              Keep your Recovery Key in a safe place.
               Smartbook cannot restore the original version
               if you lose this key
            </p>
          </div>
        `;

        const status =
          document.getElementById("security-vault-status");

        const badge =
          document.getElementById("security-vault-badge");

        if (status) status.textContent = "Established";
        if (badge) badge.textContent = "Created";

        showToast(
          "Recovery Key verified. Safe is ready for use.",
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

      if (status) status.textContent = "Waiting for Recovery Key backup";
      if (badge) badge.textContent = "Awaiting verification";

      showToast(
        "The vault has been created. Please back up the Recovery Key.",
        "success"
      );

    } catch (error) {
      console.error("Lỗi tạo két:", error);

      showToast(
        error.message || "Unable to create a secure vault.",
        "warning"
      );

            // Tắt tiến trình khi xảy ra lỗi.
      progress.hidden = true;

      // Cho phép người dùng thử lại.
      submitButton.disabled = false;
      submitButton.textContent = "🔐 Create a secure vault";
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
      "The account has not been granted access to any pages by the Admin.",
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

  initSmartbookAI({
    auth,
    navigateTo: pageId => navigation.navigateTo(pageId),
    showToast
  });

  // Chế độ xem trước giao diện.
  const previewMode =
    new URLSearchParams(window.location.search).get("preview") === "1";

  if (previewMode) {
    startApp("Bản xem trước");
  }
}

/* 16. KHỞI CHẠY ỨNG DỤNG */
initSmartbook();
