
/* =========================================================
   SMARTBOOK - VAULT STORAGE
   PHIÊN BẢN TÍCH HỢP ECDH KEY EXCHANGE

   Chức năng:
   1. Tạo và lưu két bảo mật.
   2. Tạo ECDH Key Pair cho tài khoản.
   3. Tải thông tin két từ Firestore.
   4. Kiểm tra két đã tồn tại.
   5. Mở két bằng mật khẩu.
   6. Mở két bằng Recovery Key.
   7. Đặt lại mật khẩu bằng Recovery Key.

   Firestore path:
   users/{uid}/vault/main

   BẢO MẬT:
   - Master Key không gửi lên máy chủ.
   - Recovery Key không lưu plaintext.
   - Password không gửi lên Firestore.
   - ECDH Private Key không lưu plaintext.
   - Private Key Envelope được mã hóa bằng Master Key.
   - ECDH Private Key trong phiên là non-extractable.
   - Mọi thao tác giải mã diễn ra trên thiết bị.

   TƯƠNG THÍCH:
   - Vault V1 cũ không có keyExchange vẫn mở được.
   - Không thay đổi Vault ID.
   - Không thay đổi Recovery Envelope.
   ========================================================= */

import { auth, db } from "../js/firebase-config.js";

import {
  doc,
  getDoc,
  runTransaction,
  serverTimestamp
} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-firestore.js";

import {
  createVault,
  unlockVaultWithPassword,
  unlockVaultWithRecoveryKey,
  resetVaultPasswordWithRecoveryKey,
  createReplacementRecoveryEnvelope
} from "./key-manager.js";

import {
  createVaultKeyExchange,
  unlockVaultKeyExchange
} from "./vault-key-exchange.js";

import {
  startVaultSession,
  lockVaultSession
} from "./vault-session.js";


// =========================================================
// 1. CẤU HÌNH
// =========================================================

const VAULT_VERSION = 1;
const VAULT_COLLECTION = "vault";
const VAULT_DOCUMENT = "main";


// =========================================================
// 2. KIỂM TRA TÀI KHOẢN
// =========================================================

// Kiểm tra người dùng đã đăng nhập và UID chính xác.
function validateUser(uid) {
  if (!uid || typeof uid !== "string") {
    throw new Error("UID không hợp lệ.");
  }

  const currentUser = auth.currentUser;

  if (!currentUser) {
    throw new Error("Bạn chưa đăng nhập Firebase.");
  }

  if (currentUser.uid !== uid) {
    throw new Error(
      "UID không khớp với tài khoản đang đăng nhập."
    );
  }

  return currentUser;
}

// Tạo tham chiếu tài liệu két của người dùng.
function getVaultDocumentRef(uid) {
  return doc(
    db,
    "users",
    uid,
    VAULT_COLLECTION,
    VAULT_DOCUMENT
  );
}


// =========================================================
// 3. KIỂM TRA CẤU TRÚC KÉT
// =========================================================

// Kiểm tra dữ liệu đọc từ Firestore trước khi sử dụng.
function validateVaultRecord(record, uid) {
  if (!record || typeof record !== "object") {
    throw new Error("Dữ liệu két không hợp lệ.");
  }

  if (record.version !== VAULT_VERSION) {
    throw new Error("Phiên bản két không được hỗ trợ.");
  }

  if (record.ownerUid !== uid) {
    throw new Error("Két không thuộc tài khoản hiện tại.");
  }

  if (
    typeof record.vaultId !== "string" ||
    !record.vaultId
  ) {
    throw new Error("Vault ID không hợp lệ.");
  }

  if (
    !record.envelopes ||
    !record.envelopes.password ||
    !record.envelopes.recovery
  ) {
    throw new Error("Két thiếu gói khóa bảo vệ.");
  }

  if (record.status !== "active") {
    throw new Error("Két hiện không hoạt động.");
  }

  // keyExchange là trường bổ sung.
  // Không bắt buộc để tương thích Vault V1 cũ.
  if (record.keyExchange !== undefined &&
      record.keyExchange !== null) {

    if (
      typeof record.keyExchange !== "object" ||
      record.keyExchange.version !== 1 ||
      record.keyExchange.algorithm !== "ECDH-P256" ||
      !record.keyExchange.publicKey ||
      !record.keyExchange.privateKeyEnvelope
    ) {
      throw new Error(
        "Dữ liệu trao đổi khóa ECDH không hợp lệ."
      );
    }
  }

  return true;
}

// Chuẩn hóa object để so sánh dữ liệu không phụ thuộc thứ tự thuộc tính.
function stableStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return "[" + value.map(stableStringify).join(",") + "]";
  }

  const keys = Object.keys(value).sort();

  return "{" + keys.map(key =>
    JSON.stringify(key) + ":" + stableStringify(value[key])
  ).join(",") + "}";
}


// =========================================================
// 4. TẠO VÀ LƯU KÉT
// =========================================================

// Tạo Master Key, Recovery Key và ECDH Key Pair.
//
// Firestore chỉ nhận:
// - Password Envelope.
// - Recovery Envelope.
// - Public Key.
// - Private Key Envelope đã mã hóa.
//
// ECDH Private Key non-extractable được giữ trong phiên.
// Recovery Key chỉ trả về sau khi Firestore lưu thành công.
export async function createAndSaveVault({
  uid,
  password
}) {
  validateUser(uid);

  if (
    typeof password !== "string" ||
    !password
  ) {
    throw new Error(
      "Vui lòng nhập mật khẩu bảo vệ két."
    );
  }

  // 1. Tạo Vault V1.
  const vault = await createVault({
    uid,
    password
  });

  if (
    !vault ||
    vault.version !== VAULT_VERSION ||
    !vault.vaultId ||
    !vault.masterKey ||
    !vault.envelopes ||
    !vault.envelopes.password ||
    !vault.envelopes.recovery ||
    !vault.recoveryKey
  ) {
    throw new Error(
      "Dữ liệu két được tạo không hợp lệ."
    );
  }

  // 2. Tạo ECDH Key Pair.
  // Hàm trả về:
  // - record: dữ liệu an toàn để lưu Firestore.
  // - privateKey: khóa riêng non-extractable cho phiên.
  const exchangeResult = await createVaultKeyExchange({
    uid,
    vaultId: vault.vaultId,
    masterKey: vault.masterKey
  });

  if (
    !exchangeResult ||
    !exchangeResult.record ||
    !exchangeResult.privateKey
  ) {
    throw new Error(
      "Không thể tạo khóa trao đổi ECDH."
    );
  }

  const vaultRef = getVaultDocumentRef(uid);

  // 3. Chuẩn bị dữ liệu lưu Firestore.
  const record = {
    version: VAULT_VERSION,
    ownerUid: uid,
    vaultId: vault.vaultId,

    envelopes: vault.envelopes,

    // Chỉ lưu Public Key và Private Key Envelope.
    // Không lưu CryptoKey riêng.
    keyExchange: exchangeResult.record,

    status: "active",
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp()
  };

  // 4. Mở phiên với cả Master Key và ECDH Private Key.
  startVaultSession(vault.masterKey, {
    exchangePrivateKey: exchangeResult.privateKey
  });

  try {
    // 5. Transaction bảo đảm không ghi đè két cũ.
    await runTransaction(db, async (transaction) => {
      const existing = await transaction.get(vaultRef);

      if (existing.exists()) {
        throw new Error(
          "Tài khoản đã có két bảo mật. " +
          "Không thể tạo hoặc ghi đè két hiện tại."
        );
      }

      transaction.set(vaultRef, record);
    });

    // 6. Chỉ trả Recovery Key sau khi lưu thành công.
    return {
      success: true,
      vaultId: vault.vaultId,
      recoveryKey: vault.recoveryKey,
      message: "Tạo và lưu két bảo mật thành công."
    };

  } catch (error) {
    // Nếu lưu Firestore thất bại, khóa phiên mới.
    lockVaultSession("vault-create-failed");

    throw error;
  }
}


// =========================================================
// 5. TẢI THÔNG TIN KÉT
// =========================================================

// Tải Envelope và metadata của tài khoản.
// Không tải Master Key từ máy chủ.
export async function loadVaultRecord({ uid }) {
  validateUser(uid);

  const vaultRef = getVaultDocumentRef(uid);
  const snapshot = await getDoc(vaultRef);

  if (!snapshot.exists()) {
    return null;
  }

  const record = snapshot.data();

  validateVaultRecord(record, uid);

  return record;
}


// =========================================================
// 6. KIỂM TRA KÉT ĐÃ TỒN TẠI
// =========================================================

// Trả về true nếu tài khoản đã có két hoạt động.
export async function hasSavedVault({ uid }) {
  const record = await loadVaultRecord({ uid });

  return Boolean(record);
}


// =========================================================
// 7. HÀM KHÔI PHỤC ECDH PRIVATE KEY
// =========================================================

// Khôi phục ECDH Private Key từ Envelope.
//
// Vault V1 cũ chưa có keyExchange:
// - Trả về null.
// - Không làm gián đoạn quá trình mở Vault.
//
// Vault đã có keyExchange:
// - Giải mã Private Key bằng Master Key.
// - Import khóa dưới dạng non-extractable.
async function restoreExchangePrivateKey({
  uid,
  record,
  masterKey
}) {
  if (!record.keyExchange) {
    return null;
  }

  return await unlockVaultKeyExchange({
    uid,
    vaultId: record.vaultId,
    masterKey,
    keyExchange: record.keyExchange
  });
}


// =========================================================
// 8. MỞ KÉT BẰNG MẬT KHẨU
// =========================================================

// Dùng Password Envelope giải mã Master Key.
// Sau đó khôi phục ECDH Private Key nếu Vault đã có.
export async function unlockSavedVaultWithPassword({
  uid,
  password
}) {
  validateUser(uid);

  if (
    typeof password !== "string" ||
    !password
  ) {
    throw new Error("Vui lòng nhập mật khẩu.");
  }

  const record = await loadVaultRecord({ uid });

  if (!record) {
    throw new Error(
      "Tài khoản chưa có két bảo mật."
    );
  }

  // 1. Giải mã Master Key trên thiết bị.
  const masterKey = await unlockVaultWithPassword({
    uid,
    vaultId: record.vaultId,
    password,
    envelope: record.envelopes.password
  });

  // 2. Khôi phục ECDH Private Key nếu có.
  const exchangePrivateKey = await restoreExchangePrivateKey({
    uid,
    record,
    masterKey
  });

  // 3. Mở phiên Vault.
  startVaultSession(masterKey, {
    exchangePrivateKey
  });

  return {
    success: true,
    vaultId: record.vaultId,
    hasExchangeKey: Boolean(exchangePrivateKey),
    message: "Mở két bằng mật khẩu thành công."
  };
}


// =========================================================
// 9. MỞ KÉT BẰNG RECOVERY KEY
// =========================================================

// Dùng Recovery Key giải mã Recovery Envelope.
// Sau đó khôi phục ECDH Private Key nếu Vault đã có.
export async function unlockSavedVaultWithRecoveryKey({
  uid,
  recoveryKey
}) {
  validateUser(uid);

  if (
    typeof recoveryKey !== "string" ||
    !recoveryKey.trim()
  ) {
    throw new Error(
      "Vui lòng nhập Recovery Key."
    );
  }

  const record = await loadVaultRecord({ uid });

  if (!record) {
    throw new Error(
      "Tài khoản chưa có két bảo mật."
    );
  }

  // 1. Khôi phục Master Key trên thiết bị.
  const masterKey = await unlockVaultWithRecoveryKey({
    uid,
    vaultId: record.vaultId,
    recoveryKey: recoveryKey.trim(),
    envelope: record.envelopes.recovery
  });

  // 2. Khôi phục ECDH Private Key nếu có.
  const exchangePrivateKey = await restoreExchangePrivateKey({
    uid,
    record,
    masterKey
  });

  // 3. Mở phiên Vault.
  startVaultSession(masterKey, {
    exchangePrivateKey
  });

  return {
    success: true,
    vaultId: record.vaultId,
    hasExchangeKey: Boolean(exchangePrivateKey),
    message: "Mở két bằng Recovery Key thành công."
  };
}


/* =========================================================
   10. ĐẶT LẠI MẬT KHẨU BẰNG RECOVERY KEY

   Nguyên tắc:
   - Giải mã Master Key bằng Recovery Key.
   - Tạo Password Envelope mới.
   - Giữ nguyên Recovery Envelope.
   - Giữ nguyên ECDH Key Exchange Envelope.
   - Không thay Vault ID.
   - Chỉ mở phiên sau khi Firestore cập nhật thành công.
   ========================================================= */

export async function resetSavedVaultPasswordWithRecoveryKey({
  uid,
  recoveryKey,
  newPassword
}) {
  // 1. Xác minh tài khoản Firebase.
  validateUser(uid);

  if (
    typeof recoveryKey !== "string" ||
    !recoveryKey.trim()
  ) {
    throw new Error(
      "Vui lòng nhập Recovery Key."
    );
  }

  if (
    typeof newPassword !== "string" ||
    !newPassword
  ) {
    throw new Error(
      "Vui lòng nhập mật khẩu két mới."
    );
  }

  // 2. Đọc Vault hiện tại.
  const record = await loadVaultRecord({ uid });

  if (!record) {
    throw new Error(
      "Tài khoản chưa có két bảo mật."
    );
  }

  // 3. Khôi phục Master Key và tạo Password Envelope mới.
  const resetResult =
    await resetVaultPasswordWithRecoveryKey({
      uid,
      vaultId: record.vaultId,
      recoveryKey: recoveryKey.trim(),
      newPassword,
      recoveryEnvelope: record.envelopes.recovery
    });

  if (
    !resetResult ||
    !resetResult.masterKey ||
    !resetResult.passwordEnvelope
  ) {
    throw new Error(
      "Không thể tạo Password Envelope mới."
    );
  }

  // 4. Khôi phục ECDH Private Key trước khi cập nhật.
  // Nếu Envelope lỗi, không thay đổi dữ liệu Firestore.
  const exchangePrivateKey = await restoreExchangePrivateKey({
    uid,
    record,
    masterKey: resetResult.masterKey
  });

  const vaultRef = getVaultDocumentRef(uid);

  // 5. Cập nhật bằng Firestore Transaction.
  await runTransaction(db, async (transaction) => {
    const snapshot = await transaction.get(vaultRef);

    if (!snapshot.exists()) {
      throw new Error(
        "Vault không còn tồn tại trên hệ thống."
      );
    }

    const currentRecord = snapshot.data();

    // Kiểm tra quyền sở hữu và trạng thái Vault.
    validateVaultRecord(currentRecord, uid);

    // Kiểm tra Vault ID không thay đổi.
    if (currentRecord.vaultId !== record.vaultId) {
      throw new Error(
        "Vault đã thay đổi trong quá trình khôi phục. " +
        "Vui lòng thực hiện lại."
      );
    }

    // Kiểm tra Recovery Envelope không bị thay đổi.
    const oldRecoveryEnvelope = stableStringify(
      record.envelopes.recovery
    );

    const currentRecoveryEnvelope = stableStringify(
      currentRecord.envelopes.recovery
    );

    if (oldRecoveryEnvelope !== currentRecoveryEnvelope) {
      throw new Error(
        "Recovery Envelope đã thay đổi. " +
        "Không thể tiếp tục cập nhật mật khẩu."
      );
    }

    // Kiểm tra ECDH Envelope không bị thay đổi.
    const oldExchangeRecord = stableStringify(
      record.keyExchange ?? null
    );

    const currentExchangeRecord = stableStringify(
      currentRecord.keyExchange ?? null
    );

    if (oldExchangeRecord !== currentExchangeRecord) {
      throw new Error(
        "Khóa trao đổi ECDH đã thay đổi. " +
        "Không thể tiếp tục cập nhật mật khẩu."
      );
    }

    // Chỉ cập nhật Password Envelope và thời gian.
    // Không ghi đè các Envelope khác.
    transaction.update(vaultRef, {
      "envelopes.password": resetResult.passwordEnvelope,
      updatedAt: serverTimestamp()
    });
  });

  // 6. Mở phiên sau khi Firestore cập nhật thành công.
  startVaultSession(resetResult.masterKey, {
    exchangePrivateKey
  });

  return {
    success: true,
    vaultId: record.vaultId,
    hasExchangeKey: Boolean(exchangePrivateKey),
    message:
      "Khôi phục và đặt lại mật khẩu két thành công."
  };
}

// =========================================================
// 11. THAY RECOVERY KEY KHI CÒN MẬT KHẨU BẢO MẬT
// =========================================================

export async function prepareSavedVaultRecoveryKeyRotation({ uid, password }) {
  validateUser(uid);
  if (typeof password !== "string" || !password) {
    throw new Error("Vui lòng nhập mật khẩu bảo mật hiện tại.");
  }

  const record = await loadVaultRecord({ uid });
  if (!record) throw new Error("Tài khoản chưa có két bảo mật.");

  // Hàm này xác minh mật khẩu bằng Password Envelope hiện tại
  // rồi mới tạo Recovery Key và Envelope mới trên thiết bị.
  const prepared = await createReplacementRecoveryEnvelope({
    uid,
    vaultId: record.vaultId,
    password,
    passwordEnvelope: record.envelopes.password
  });

  return {
    success: true,
    uid,
    vaultId: record.vaultId,
    oldRecoveryEnvelope: record.envelopes.recovery,
    passwordEnvelope: record.envelopes.password,
    keyExchange: record.keyExchange ?? null,
    recoveryKey: prepared.recoveryKey,
    recoveryEnvelope: prepared.recoveryEnvelope
  };
}

export async function commitSavedVaultRecoveryKeyRotation(prepared) {
  if (!prepared || typeof prepared.uid !== "string" || !prepared.recoveryEnvelope) {
    throw new Error("Thông tin thay Recovery Key không hợp lệ.");
  }

  validateUser(prepared.uid);
  const vaultRef = getVaultDocumentRef(prepared.uid);

  await runTransaction(db, async (transaction) => {
    const snapshot = await transaction.get(vaultRef);
    if (!snapshot.exists()) throw new Error("Vault không còn tồn tại.");

    const current = snapshot.data();
    validateVaultRecord(current, prepared.uid);

    if (current.vaultId !== prepared.vaultId ||
        stableStringify(current.envelopes?.password) !== stableStringify(prepared.passwordEnvelope) ||
        stableStringify(current.envelopes?.recovery) !== stableStringify(prepared.oldRecoveryEnvelope) ||
        stableStringify(current.keyExchange ?? null) !== stableStringify(prepared.keyExchange)) {
      throw new Error("Dữ liệu Vault đã thay đổi. Recovery Key chưa được thay. Vui lòng thực hiện lại.");
    }

    // Chỉ thay Recovery Envelope. Các khóa và dữ liệu khác giữ nguyên.
    transaction.update(vaultRef, {
      "envelopes.recovery": prepared.recoveryEnvelope,
      updatedAt: serverTimestamp()
    });
  });

  return { success: true, message: "Đã thay Recovery Key thành công." };
}

