
/* =========================================================
   SMARTBOOK - VAULT SESSION
   QUẢN LÝ PHIÊN KÉT BẢO MẬT

   Nhiệm vụ:
   1. Giữ Master Key trong bộ nhớ phiên.
   2. Giữ ECDH Private Key trong bộ nhớ phiên.
   3. Tự khóa sau thời gian không hoạt động.
   4. Hỗ trợ khóa ngay lập tức.
   5. Thông báo cho module khác khi két bị khóa.
   6. Xóa tham chiếu các khóa khi kết thúc phiên.

   NGUYÊN TẮC:
   - Không lưu Master Key xuống Storage.
   - Không lưu ECDH Private Key xuống Storage.
   - ECDH Private Key phải là non-extractable.
   - Vault V1 không có ECDH vẫn hoạt động bình thường.
   ========================================================= */


/* ---------------------------------------------------------
   1. CẤU HÌNH MẶC ĐỊNH
   --------------------------------------------------------- */

// Thời gian mặc định: không hoạt động 5 phút thì tự khóa.
export const DEFAULT_IDLE_TIMEOUT = 5 * 60 * 1000;

// Giới hạn thời gian tự khóa: 1 phút đến 24 giờ.
const MIN_IDLE_TIMEOUT = 60 * 1000;
const MAX_IDLE_TIMEOUT = 24 * 60 * 60 * 1000;


/* ---------------------------------------------------------
   2. TRẠNG THÁI PHIÊN
   --------------------------------------------------------- */

// Master Key chỉ tồn tại trong bộ nhớ JavaScript.
let sessionMasterKey = null;

// ECDH Private Key chỉ tồn tại trong bộ nhớ phiên.
// Có thể null nếu đây là Vault V1 chưa thiết lập ECDH.
let sessionExchangePrivateKey = null;

// Trạng thái phiên.
let sessionUnlocked = false;

// Thời gian hoạt động gần nhất.
let lastActivityAt = 0;

// Thời gian tự khóa.
let idleTimeoutMs = DEFAULT_IDLE_TIMEOUT;

// Bộ hẹn giờ tự khóa.
let idleTimer = null;

// Danh sách hàm nhận thông báo khi két bị khóa.
const lockListeners = new Set();

// Trạng thái đã gắn sự kiện trình duyệt.
let eventsAttached = false;


/* =========================================================
   3. KIỂM TRA MASTER KEY VÀ ECDH PRIVATE KEY
   ========================================================= */

// Kiểm tra Master Key Smartbook sử dụng HKDF-SHA-256.
function validateMasterKey(masterKey) {
  if (
    !masterKey ||
    masterKey.type !== "secret" ||
    masterKey.algorithm?.name !== "HKDF" ||
    masterKey.extractable !== false ||
    !masterKey.usages.includes("deriveKey")
  ) {
    throw new Error(
      "Master Key không hợp lệ. " +
      "Yêu cầu HKDF, non-extractable, deriveKey."
    );
  }

  return true;
}

// Kiểm tra ECDH Private Key trước khi đưa vào phiên.
// Không bắt buộc có khóa này để tương thích Vault V1.
function validateExchangePrivateKey(privateKey) {
  if (privateKey === null || privateKey === undefined) {
    return true;
  }

  if (
    privateKey.type !== "private" ||
    privateKey.algorithm?.name !== "ECDH" ||
    privateKey.algorithm?.namedCurve !== "P-256" ||
    privateKey.extractable !== false ||
    !privateKey.usages.includes("deriveBits")
  ) {
    throw new Error(
      "ECDH Private Key không hợp lệ. " +
      "Yêu cầu ECDH P-256, non-extractable, deriveBits."
    );
  }

  return true;
}


/* ---------------------------------------------------------
   4. QUẢN LÝ BỘ HẸN GIỜ
   --------------------------------------------------------- */

// Hủy bộ hẹn giờ cũ.
function clearIdleTimer() {
  if (idleTimer !== null) {
    clearTimeout(idleTimer);
    idleTimer = null;
  }
}

// Đặt lại bộ hẹn giờ tự khóa.
function resetIdleTimer() {
  clearIdleTimer();

  if (!sessionUnlocked) return;

  const elapsed = Date.now() - lastActivityAt;
  const remaining = Math.max(0, idleTimeoutMs - elapsed);

  idleTimer = setTimeout(() => {
    const inactiveTime = Date.now() - lastActivityAt;

    if (inactiveTime >= idleTimeoutMs) {
      lockVaultSession("idle-timeout");
    } else {
      resetIdleTimer();
    }
  }, remaining);
}


/* ---------------------------------------------------------
   5. THEO DÕI HOẠT ĐỘNG NGƯỜI DÙNG
   --------------------------------------------------------- */

// Ghi nhận hoạt động và gia hạn thời gian mở két.
export function recordVaultActivity() {
  if (!sessionUnlocked) return false;

  lastActivityAt = Date.now();
  resetIdleTimer();

  return true;
}

// Xử lý hoạt động của người dùng.
function handleUserActivity() {
  recordVaultActivity();
}

// Khi người dùng quay lại tab, kiểm tra thời gian không hoạt động.
function handleVisibilityChange() {
  if (!sessionUnlocked) return;

  if (document.visibilityState === "visible") {
    const inactiveTime = Date.now() - lastActivityAt;

    if (inactiveTime >= idleTimeoutMs) {
      lockVaultSession("idle-timeout");
    } else {
      resetIdleTimer();
    }
  }
}

// Khi trang bị đóng hoặc chuyển khỏi tài liệu hiện tại.
function handlePageHide() {
  lockVaultSession("page-hidden");
}


/* ---------------------------------------------------------
   6. GẮN VÀ GỠ SỰ KIỆN
   --------------------------------------------------------- */

// Theo dõi hoạt động trình duyệt.
function attachBrowserEvents() {
  if (eventsAttached || typeof window === "undefined") return;

  window.addEventListener("pointerdown", handleUserActivity, {
    passive: true
  });

  window.addEventListener("keydown", handleUserActivity, {
    passive: true
  });

  window.addEventListener("touchstart", handleUserActivity, {
    passive: true
  });

  window.addEventListener("wheel", handleUserActivity, {
    passive: true
  });

  window.addEventListener("mousemove", handleUserActivity, {
    passive: true
  });

  document.addEventListener(
    "visibilitychange",
    handleVisibilityChange
  );

  window.addEventListener("pagehide", handlePageHide);

  eventsAttached = true;
}

// Gỡ các sự kiện theo dõi.
function detachBrowserEvents() {
  if (!eventsAttached || typeof window === "undefined") return;

  window.removeEventListener("pointerdown", handleUserActivity);
  window.removeEventListener("keydown", handleUserActivity);
  window.removeEventListener("touchstart", handleUserActivity);
  window.removeEventListener("wheel", handleUserActivity);
  window.removeEventListener("mousemove", handleUserActivity);

  document.removeEventListener(
    "visibilitychange",
    handleVisibilityChange
  );

  window.removeEventListener("pagehide", handlePageHide);

  eventsAttached = false;
}


/* ---------------------------------------------------------
   7. MỞ PHIÊN KÉT
   --------------------------------------------------------- */

// Mở phiên sau khi giải mã Master Key thành công.
//
// options.exchangePrivateKey:
// - Có khóa: phiên hỗ trợ trao đổi khóa ECDH.
// - Không có khóa: vẫn hỗ trợ Vault V1 cũ.
//
// API startVaultSession(masterKey) cũ vẫn tương thích.
export function startVaultSession(
  masterKey,
  options = {}
) {
  validateMasterKey(masterKey);

  const exchangePrivateKey =
    options.exchangePrivateKey ?? null;

  validateExchangePrivateKey(exchangePrivateKey);

  const requestedTimeout =
    options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT;

  if (
    !Number.isFinite(requestedTimeout) ||
    requestedTimeout < MIN_IDLE_TIMEOUT ||
    requestedTimeout > MAX_IDLE_TIMEOUT
  ) {
    throw new Error("Thời gian tự khóa không hợp lệ.");
  }

  // Khóa phiên cũ trước khi mở phiên mới.
  if (sessionUnlocked) {
    lockVaultSession("session-replaced");
  }

  // Giữ các khóa trong bộ nhớ phiên.
  sessionMasterKey = masterKey;
  sessionExchangePrivateKey = exchangePrivateKey;

  sessionUnlocked = true;

  idleTimeoutMs = requestedTimeout;
  lastActivityAt = Date.now();

  // Bắt đầu theo dõi hoạt động.
  attachBrowserEvents();

  // Bắt đầu đếm thời gian tự khóa.
  resetIdleTimer();

  return getVaultSessionStatus();
}


/* ---------------------------------------------------------
   8. LẤY MASTER KEY CỦA PHIÊN
   --------------------------------------------------------- */

// Chỉ lấy Master Key khi két đang mở.
export function getVaultKey() {
  if (!sessionUnlocked || !sessionMasterKey) {
    throw new Error(
      "Két đang khóa. Vui lòng mở két trước."
    );
  }

  // Kiểm tra phiên có hết hạn hay chưa.
  if (Date.now() - lastActivityAt >= idleTimeoutMs) {
    lockVaultSession("idle-timeout");

    throw new Error("Phiên két đã hết hạn.");
  }

  return sessionMasterKey;
}


/* ---------------------------------------------------------
   9. LẤY ECDH PRIVATE KEY CỦA PHIÊN
   --------------------------------------------------------- */

// Lấy ECDH Private Key để tạo Shared Secret.
// Không export khóa riêng.
// Không trả khóa nếu Vault chưa được mở hoặc hết hạn.
export function getVaultExchangePrivateKey() {
  if (!sessionUnlocked) {
    throw new Error(
      "Két đang khóa. Vui lòng mở két trước."
    );
  }

  // Kiểm tra thời gian phiên.
  if (Date.now() - lastActivityAt >= idleTimeoutMs) {
    lockVaultSession("idle-timeout");

    throw new Error("Phiên két đã hết hạn.");
  }

  if (!sessionExchangePrivateKey) {
    throw new Error(
      "Vault chưa có khóa trao đổi ECDH. " +
      "Tài khoản cần thiết lập khóa trao đổi trước."
    );
  }

  return sessionExchangePrivateKey;
}

// Kiểm tra phiên hiện tại đã có ECDH Private Key hay chưa.
// Không tự động tạo khóa và không thay đổi trạng thái phiên.
export function hasVaultExchangeKey() {
  if (!sessionUnlocked) return false;

  if (Date.now() - lastActivityAt >= idleTimeoutMs) {
    lockVaultSession("idle-timeout");
    return false;
  }

  return Boolean(sessionExchangePrivateKey);
}


/* ---------------------------------------------------------
   10. KHÓA KÉT
   --------------------------------------------------------- */

// Khóa phiên và xóa tham chiếu đến toàn bộ khóa.
export function lockVaultSession(reason = "manual") {
  const wasUnlocked = sessionUnlocked;

  // Ngăn các thao tác tiếp tục sử dụng phiên.
  sessionUnlocked = false;

  // Xóa tham chiếu Master Key.
  sessionMasterKey = null;

  // Xóa tham chiếu ECDH Private Key.
  sessionExchangePrivateKey = null;

  // Xóa thông tin thời gian phiên.
  lastActivityAt = 0;

  // Hủy bộ hẹn giờ.
  clearIdleTimer();

  // Gỡ sự kiện trình duyệt.
  detachBrowserEvents();

  // Chỉ thông báo khi phiên thực sự đang mở.
  if (wasUnlocked) {
    for (const listener of lockListeners) {
      try {
        listener({
          reason,
          lockedAt: Date.now()
        });
      } catch (error) {
        console.error(
          "Lỗi callback khi khóa két:",
          error
        );
      }
    }
  }

  return wasUnlocked;
}


/* ---------------------------------------------------------
   11. ĐĂNG KÝ NHẬN THÔNG BÁO KHÓA KÉT
   --------------------------------------------------------- */

// Module giao diện có thể đăng ký để cập nhật trạng thái.
export function onVaultLocked(callback) {
  if (typeof callback !== "function") {
    throw new TypeError("Callback phải là một hàm.");
  }

  lockListeners.add(callback);

  // Trả về hàm hủy đăng ký.
  return () => {
    lockListeners.delete(callback);
  };
}


/* ---------------------------------------------------------
   12. KIỂM TRA TRẠNG THÁI PHIÊN
   --------------------------------------------------------- */

// Trả về thông tin phiên, không trả về bất kỳ khóa nào.
export function getVaultSessionStatus() {
  if (!sessionUnlocked) {
    return {
      unlocked: false,
      hasExchangeKey: false,
      idleTimeoutMs,
      lastActivityAt: null,
      expiresAt: null
    };
  }

  return {
    unlocked: true,
    hasExchangeKey: Boolean(sessionExchangePrivateKey),
    idleTimeoutMs,
    lastActivityAt,
    expiresAt: lastActivityAt + idleTimeoutMs
  };
}

// Kiểm tra két đang mở hay đang khóa.
export function isVaultUnlocked() {
  if (!sessionUnlocked) return false;

  if (Date.now() - lastActivityAt >= idleTimeoutMs) {
    lockVaultSession("idle-timeout");
    return false;
  }

  return true;
}


/* ---------------------------------------------------------
   13. ĐIỀU CHỈNH THỜI GIAN TỰ KHÓA
   --------------------------------------------------------- */

// Người dùng có thể chọn thời gian tự khóa mới.
export function setVaultIdleTimeout(timeoutMs) {
  if (
    !Number.isFinite(timeoutMs) ||
    timeoutMs < MIN_IDLE_TIMEOUT ||
    timeoutMs > MAX_IDLE_TIMEOUT
  ) {
    throw new Error(
      "Thời gian tự khóa phải từ 1 phút đến 24 giờ."
    );
  }

  idleTimeoutMs = timeoutMs;

  if (sessionUnlocked) {
    resetIdleTimer();
  }

  return idleTimeoutMs;
}
