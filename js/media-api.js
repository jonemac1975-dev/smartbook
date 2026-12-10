
/* =========================================================
   SMARTBOOK - MEDIA API
   Dùng chung cho tất cả các trang.

   Chức năng:
   - Nén ảnh trước khi mã hóa.
   - Mã hóa media bằng Master Key của Vault.
   - Upload ciphertext lên Cloudinary RAW.
   - Xác minh media qua Smartbook Worker.
   - Tải xuống và giải mã trên thiết bị.
   - Hỗ trợ media cũ chưa mã hóa.
   - Xóa media cũ và media mới.

   Worker: smartbook-api
   Encryption: AES-256-GCM
   Key derivation: HKDF-SHA-256
   ========================================================= */

import {
  getVaultKey,
  recordVaultActivity
} from "../scripts/vault-session.js";

const SMARTBOOK_API =
  "https://smartbook-api.truongthanh10101971.workers.dev";

/* =========================================================
   1. CẤU HÌNH
   ========================================================= */

const MEDIA_CATEGORIES = [
  "avatar",
  "image",
  "video",
  "file"
];

const MEDIA_PAGES = [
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

const MEDIA_ENCRYPTION_VERSION = 1;
const MEDIA_ENCRYPTION_ALGORITHM = "AES-256-GCM";
const MEDIA_KEY_DERIVATION = "HKDF-SHA-256";

/* =========================================================
   2. HÀM TIỆN ÍCH
   ========================================================= */

// Tạo ID ngẫu nhiên cho từng media.
function createMediaId() {
  if (crypto.randomUUID) {
    return crypto.randomUUID();
  }

  const bytes = crypto.getRandomValues(
    new Uint8Array(16)
  );

  return Array.from(bytes)
    .map(value => value.toString(16).padStart(2, "0"))
    .join("");
}

// Chuyển dữ liệu sang Base64 để lưu metadata.
function bytesToBase64(bytes) {
  let binary = "";

  const chunkSize = 0x8000;

  for (
    let offset = 0;
    offset < bytes.length;
    offset += chunkSize
  ) {
    binary += String.fromCharCode(
      ...bytes.subarray(
        offset,
        Math.min(offset + chunkSize, bytes.length)
      )
    );
  }

  return btoa(binary);
}

// Chuyển Base64 về Uint8Array.
function base64ToBytes(base64) {
  const binary = atob(base64);

  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

// Kiểm tra loại media và trang.
function validateMediaLocation(category, page) {
  if (!MEDIA_CATEGORIES.includes(category)) {
    throw new Error("MEDIA_CATEGORY_INVALID");
  }

  if (!MEDIA_PAGES.includes(page)) {
    throw new Error("MEDIA_PAGE_INVALID");
  }
}

// Lấy UID hiện tại.
function getCurrentMediaUid() {
  const uid = window.smartbookAuth?.currentUser?.uid;

  if (!uid) {
    throw new Error("MEDIA_USER_NOT_SIGNED_IN");
  }

  return uid;
}

// Lấy Master Key khi Vault đang mở.
// Không export Master Key.
function getActiveMasterKey() {
  recordVaultActivity();

  const masterKey = getVaultKey();

  if (
    masterKey.algorithm?.name !== "HKDF" ||
    masterKey.extractable !== false ||
    !masterKey.usages.includes("deriveKey")
  ) {
    throw new Error("MEDIA_MASTER_KEY_INVALID");
  }

  return masterKey;
}

/* =========================================================
   3. DẪN XUẤT KHÓA AES CHO TỪNG MEDIA
   ========================================================= */

// Mỗi media có salt và khóa AES riêng.
// Master Key không bị xuất ra khỏi CryptoKey.
async function deriveMediaKey(
  masterKey,
  salt,
  {
    uid,
    category,
    page,
    mediaId
  }
) {
  const info = new TextEncoder().encode(
    [
      "SMARTBOOK",
      "MEDIA",
      "ENCRYPTION",
      "V1",
      uid,
      category,
      page,
      mediaId
    ].join(":")
  );

  return await crypto.subtle.deriveKey(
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

// Tạo dữ liệu xác thực bổ sung.
// Khi giải mã phải sử dụng chính xác cùng ngữ cảnh.
function createMediaAAD({
  uid,
  category,
  page,
  mediaId,
  version
}) {
  return new TextEncoder().encode(
    JSON.stringify({
      app: "SMARTBOOK",
      version,
      uid,
      category,
      page,
      mediaId
    })
  );
}

/* =========================================================
   4. MÃ HÓA MEDIA
   ========================================================= */

async function encryptMediaFile(
  file,
  {
    category,
    page
  }
) {
  const uid = getCurrentMediaUid();
  const masterKey = getActiveMasterKey();

  const mediaId = createMediaId();

  // Salt riêng cho từng media.
  const salt = crypto.getRandomValues(
    new Uint8Array(32)
  );

  // IV riêng cho từng lần mã hóa.
  const iv = crypto.getRandomValues(
    new Uint8Array(12)
  );

  const version = MEDIA_ENCRYPTION_VERSION;

  const aesKey = await deriveMediaKey(
    masterKey,
    salt,
    {
      uid,
      category,
      page,
      mediaId
    }
  );

  const aad = createMediaAAD({
    uid,
    category,
    page,
    mediaId,
    version
  });

  const plainBytes = await file.arrayBuffer();

  const encryptedBytes = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
      tagLength: 128
    },
    aesKey,
    plainBytes
  );

  // Không ghi nội dung rõ vào localStorage hoặc IndexedDB.
  return {
    mediaId,

    encryptedBlob: new Blob(
      [encryptedBytes],
      {
        type: "application/octet-stream"
      }
    ),

    encryption: {
      version,
      algorithm: MEDIA_ENCRYPTION_ALGORITHM,
      keyDerivation: MEDIA_KEY_DERIVATION,

      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),

      mediaId,

      // Metadata cần thiết để tạo Blob sau giải mã.
      mimeType: file.type || "application/octet-stream",
      originalFilename: file.name || "media"
    }
  };
}

/* =========================================================
   5. GIẢI MÃ MEDIA
   ========================================================= */

async function decryptMediaBlob(
  encryptedBytes,
  media
) {
  const encryption = media.encryption;

  if (
    !encryption ||
    encryption.version !== MEDIA_ENCRYPTION_VERSION ||
    encryption.algorithm !== MEDIA_ENCRYPTION_ALGORITHM ||
    encryption.keyDerivation !== MEDIA_KEY_DERIVATION ||
    !encryption.salt ||
    !encryption.iv ||
    !encryption.mediaId
  ) {
    throw new Error("MEDIA_ENCRYPTION_METADATA_INVALID");
  }

  const uid = getCurrentMediaUid();

  const category = media.category;
  const page = media.page;
  const mediaId = encryption.mediaId;

  validateMediaLocation(category, page);

  const masterKey = getActiveMasterKey();

  const salt = base64ToBytes(encryption.salt);
  const iv = base64ToBytes(encryption.iv);

  if (salt.length !== 32 || iv.length !== 12) {
    throw new Error("MEDIA_ENCRYPTION_PARAMETERS_INVALID");
  }

  const aesKey = await deriveMediaKey(
    masterKey,
    salt,
    {
      uid,
      category,
      page,
      mediaId
    }
  );

  const aad = createMediaAAD({
    uid,
    category,
    page,
    mediaId,
    version: encryption.version
  });

  let plainBytes;

  try {
    plainBytes = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aad,
        tagLength: 128
      },
      aesKey,
      encryptedBytes
    );
  } catch {
    throw new Error(
      "MEDIA_DECRYPT_FAILED"
    );
  }

  // Kiểm tra phiên Vault vẫn còn mở sau thao tác giải mã.
  getVaultKey();

  recordVaultActivity();

  return new Blob(
    [plainBytes],
    {
      type:
        encryption.mimeType ||
        "application/octet-stream"
    }
  );
}

/* =========================================================
   6. LẤY FIREBASE ID TOKEN
   ========================================================= */

async function getMediaAuthToken() {
  const auth = window.smartbookAuth;
  const user = auth?.currentUser;

  if (!user) {
    throw new Error("MEDIA_USER_NOT_SIGNED_IN");
  }

  return await user.getIdToken(true);
}

/* =========================================================
   7. GỌI SMARTBOOK WORKER
   ========================================================= */

async function callMediaWorker(path, options = {}) {
  const idToken = await getMediaAuthToken();

  const response = await fetch(
    `${SMARTBOOK_API}${path}`,
    {
      ...options,
      headers: {
        ...(options.headers || {}),
        Authorization: `Bearer ${idToken}`
      }
    }
  );

  let result;

  try {
    result = await response.json();
  } catch {
    throw new Error("MEDIA_WORKER_INVALID_RESPONSE");
  }

  if (!response.ok || !result.success) {
    const error = new Error(
      result.message ||
      result.error ||
      "MEDIA_WORKER_REQUEST_FAILED"
    );

    error.code = result.error || "MEDIA_WORKER_REQUEST_FAILED";
    error.status = response.status;
    error.result = result;

    throw error;
  }

  return result;
}

/* =========================================================
   8. XIN CHỮ KÝ UPLOAD
   ========================================================= */

export async function requestMediaUpload({
  category,
  page,
  fileName = "",
  encrypted = false
}) {
  validateMediaLocation(category, page);

  return await callMediaWorker(
    "/media/sign-upload",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        category,
        page,
        fileName,
        encrypted
      })
    }
  );
}

/* =========================================================
   9. UPLOAD TRỰC TIẾP LÊN CLOUDINARY
   ========================================================= */

async function uploadToCloudinary(file, signedData) {
  const formData = new FormData();

  formData.append("file", file);
  formData.append("api_key", signedData.apiKey);
  formData.append("timestamp", String(signedData.timestamp));
  formData.append("signature", signedData.signature);
  formData.append("folder", signedData.folder);
  formData.append("public_id", signedData.publicId);
  formData.append("context", signedData.context);
  formData.append("overwrite", String(signedData.overwrite));

  const uploadUrl =
    signedData.uploadUrl ||
    `https://api.cloudinary.com/v1_1/` +
    `${signedData.cloudName}/` +
    `${signedData.resourceType}/upload`;

  const response = await fetch(uploadUrl, {
    method: "POST",
    body: formData
  });

  let result;

  try {
    result = await response.json();
  } catch {
    throw new Error("CLOUDINARY_INVALID_RESPONSE");
  }

  if (!response.ok || !result.secure_url) {
    const error = new Error(
      result.error?.message ||
      "CLOUDINARY_UPLOAD_FAILED"
    );

    error.status = response.status;
    error.result = result;

    throw error;
  }

  return result;
}

/* =========================================================
   10. XÁC MINH MEDIA SAU UPLOAD
   ========================================================= */

export async function verifyMedia({
  category,
  page,
  publicId,
  secureUrl,
  encrypted = false
}) {
  if (!publicId || !secureUrl) {
    throw new Error("MEDIA_DATA_INVALID");
  }

  validateMediaLocation(category, page);

  return await callMediaWorker(
    "/media/verify",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        category,
        page,
        publicId,
        secureUrl,
        encrypted
      })
    }
  );
}

/* =========================================================
   11. NÉN ẢNH TRƯỚC KHI MÃ HÓA
   ========================================================= */

async function compressImageForUpload(file) {
  const supportedTypes = [
    "image/jpeg",
    "image/png",
    "image/webp"
  ];

  if (!supportedTypes.includes(file.type)) {
    return {
      file,
      compressed: false,
      originalBytes: file.size,
      uploadedBytes: file.size
    };
  }

  let bitmap;

  try {
    bitmap = await createImageBitmap(file);
  } catch (error) {
    console.warn("Không đọc được ảnh để nén:", error);

    return {
      file,
      compressed: false,
      originalBytes: file.size,
      uploadedBytes: file.size
    };
  }

  try {
    const originalWidth = bitmap.width;
    const originalHeight = bitmap.height;

    const dimensions = [1600, 1280, 1024, 800];
    const qualities = [0.42, 0.34, 0.28, 0.25];

    const targetRatio =
      file.type === "image/jpeg" ? 0.10 :
      file.type === "image/png" ? 0.05 :
      0.08;

    const targetBytes = Math.round(
      file.size * targetRatio
    );

    let bestBlob = null;

    for (const maxDimension of dimensions) {
      const scale = Math.min(
        1,
        maxDimension /
        Math.max(originalWidth, originalHeight)
      );

      const width = Math.max(
        1,
        Math.round(originalWidth * scale)
      );

      const height = Math.max(
        1,
        Math.round(originalHeight * scale)
      );

      const canvas = document.createElement("canvas");

      canvas.width = width;
      canvas.height = height;

      const context = canvas.getContext("2d");

      if (!context) continue;

      context.drawImage(
        bitmap,
        0,
        0,
        width,
        height
      );

      for (const quality of qualities) {
        const blob = await new Promise(resolve => {
          canvas.toBlob(
            resolve,
            "image/webp",
            quality
          );
        });

        if (!blob) continue;

        if (!bestBlob || blob.size < bestBlob.size) {
          bestBlob = blob;
        }

        if (blob.size <= targetBytes) {
          bestBlob = blob;
          break;
        }
      }

      if (bestBlob && bestBlob.size <= targetBytes) {
        break;
      }
    }

    if (!bestBlob || bestBlob.size >= file.size) {
      return {
        file,
        compressed: false,
        originalBytes: file.size,
        uploadedBytes: file.size
      };
    }

    const originalName =
      file.name.replace(/\.[^.]+$/, "") || "image";

    const compressedFile = new File(
      [bestBlob],
      `${originalName}.webp`,
      {
        type: "image/webp",
        lastModified: Date.now()
      }
    );

    const reductionPercent = Math.round(
      (1 - compressedFile.size / file.size) * 100
    );

    console.info("Smartbook image compression:", {
      originalSize: file.size,
      compressedSize: compressedFile.size,
      reductionPercent
    });

    return {
      file: compressedFile,
      compressed: true,
      originalBytes: file.size,
      uploadedBytes: compressedFile.size,
      reductionPercent
    };

  } finally {
    bitmap.close();
  }
}


/* =========================================================
   11B. UPLOAD AVATAR CHAT KHÔNG MÃ HÓA
   Nén ảnh -> Ký upload image -> Cloudinary -> Xác minh.
   Không sử dụng Vault Master Key.
   ========================================================= */

export async function uploadChatAvatar(file) {
  // Kiểm tra tệp đầu vào.
  if (!(file instanceof File)) {
    throw new Error("MEDIA_FILE_INVALID");
  }

  const allowedTypes = [
    "image/jpeg",
    "image/png",
    "image/webp"
  ];

  if (!allowedTypes.includes(file.type)) {
    throw new Error("CHAT_AVATAR_TYPE_INVALID");
  }

  // Giới hạn ảnh gốc 5 MB.
  if (file.size > 5 * 1024 * 1024) {
    throw new Error("CHAT_AVATAR_TOO_LARGE");
  }

  // Xác nhận tài khoản hiện tại.
  getCurrentMediaUid();

  // Bước 1: Nén ảnh.
  const compression = await compressImageForUpload(file);
  const uploadFile = compression.file;

  // Bước 2: Xin chữ ký upload không mã hóa.
  const signed = await requestMediaUpload({
    category: "avatar",
    page: "chat",
    fileName: uploadFile.name,
    encrypted: false
  });

  // Chỉ chấp nhận Cloudinary image và encrypted=false.
  if (
    signed.resourceType !== "image" ||
    signed.encrypted !== false
  ) {
    throw new Error("CHAT_AVATAR_UPLOAD_CONFIG_INVALID");
  }

  // Bước 3: Upload ảnh gốc đã nén lên Cloudinary.
  const uploaded = await uploadToCloudinary(
    uploadFile,
    signed
  );

  // Bước 4: Xác minh quyền sở hữu qua Worker.
  const verified = await verifyMedia({
    category: "avatar",
    page: "chat",
    publicId: uploaded.public_id,
    secureUrl: uploaded.secure_url,
    encrypted: false
  });

  // Bước 5: Trả metadata để lưu hồ sơ Chat.
  return {
    success: true,
    category: "avatar",
    page: "chat",

    publicId: uploaded.public_id,
    secureUrl: uploaded.secure_url,

    resourceType: uploaded.resource_type,
    format: uploaded.format,
    bytes: uploaded.bytes,

    width: uploaded.width || null,
    height: uploaded.height || null,

    encrypted: false,
    verified: true,

    originalFilename: file.name,
    originalBytes: compression.originalBytes,
    compressed: compression.compressed,
    reductionPercent: compression.reductionPercent || 0,

    verification: verified.media || null
  };
}

/* =========================================================
   UPLOAD MEDIA CHAT KHÔNG MÃ HÓA
   - Ảnh: nén WebP trước khi upload.
   - Video: upload nguyên bản.
   - Tệp: upload nguyên bản.
   - Không yêu cầu mở khóa Vault.
   - Cloudinary lưu theo resourceType tương ứng.
========================================================= */
export async function uploadChatMedia(file, { category } = {}) {
  if (!(file instanceof File)) {
    throw new Error("MEDIA_FILE_INVALID");
  }

  const allowedCategories = ["image", "video", "file"];

  if (!allowedCategories.includes(category)) {
    throw new Error("MEDIA_CATEGORY_INVALID");
  }

  const uid = getCurrentMediaUid();

  if (!uid) {
    throw new Error("MEDIA_AUTH_REQUIRED");
  }

  // Kiểm tra MIME theo category.
  if (
    category === "image" &&
    !file.type.startsWith("image/")
  ) {
    throw new Error("MEDIA_IMAGE_TYPE_INVALID");
  }

  if (
    category === "video" &&
    !file.type.startsWith("video/")
  ) {
    throw new Error("MEDIA_VIDEO_TYPE_INVALID");
  }

  // Không nhận tệp rỗng.
  if (!file.size) {
    throw new Error("MEDIA_FILE_EMPTY");
  }

  const resourceTypes = {
    image: "image",
    video: "video",
    file: "raw"
  };

  let uploadFile = file;
  let compressed = false;
  let reductionPercent = 0;

  // Chỉ nén ảnh. Video và tệp giữ nguyên bản.
  if (category === "image") {
    const result = await compressImageForUpload(file);

    if (result && result.size < file.size) {
      uploadFile = result;
      compressed = true;

      reductionPercent = Math.max(
        0,
        Math.min(
          100,
          Math.round(
            (1 - uploadFile.size / file.size) * 100
          )
        )
      );
    }
  }

  // Xin chữ ký upload không mã hóa.
  const signed = await requestMediaUpload({
    category,
    page: "chat",
    fileName: file.name,
    encrypted: false
  });

  const expectedResourceType = resourceTypes[category];

  if (
    !signed ||
    signed.encrypted !== false ||
    signed.resourceType !== expectedResourceType
  ) {
    throw new Error("MEDIA_UPLOAD_SIGNATURE_INVALID");
  }

  // Upload trực tiếp lên Cloudinary.
  const cloudinaryResult = await uploadToCloudinary(
    uploadFile,
    signed
  );

  if (
    !cloudinaryResult ||
    !cloudinaryResult.public_id ||
    !cloudinaryResult.secure_url
  ) {
    throw new Error("MEDIA_CLOUDINARY_UPLOAD_FAILED");
  }

  // Worker xác minh asset và quyền sở hữu.
  const verification = await verifyMedia({
    category,
    page: "chat",
    publicId: cloudinaryResult.public_id,
    secureUrl: cloudinaryResult.secure_url,
    encrypted: false
  });

  if (
    !verification ||
    verification.success !== true
  ) {
    throw new Error("MEDIA_UPLOAD_VERIFICATION_FAILED");
  }

    // Worker đã xác minh thành công.
  // Ưu tiên dữ liệu Worker, dự phòng bằng kết quả Cloudinary.
  const verifiedPublicId =
    verification.publicId || cloudinaryResult.public_id;

  const verifiedSecureUrl =
    verification.secureUrl || cloudinaryResult.secure_url;

  const verifiedResourceType =
    verification.resourceType || expectedResourceType;

  if (
    !verifiedPublicId ||
    !verifiedSecureUrl ||
    verifiedResourceType !== expectedResourceType
  ) {
    throw new Error("MEDIA_VERIFIED_ASSET_DATA_INVALID");
  }

  return {
    success: true,
    category,
    page: "chat",

    publicId: verifiedPublicId,
    secureUrl: verifiedSecureUrl,
    resourceType: verifiedResourceType,

    format: verification.format || cloudinaryResult.format || "",
    bytes: verification.bytes || cloudinaryResult.bytes || uploadFile.size,
    width: verification.width || cloudinaryResult.width || null,
    height: verification.height || cloudinaryResult.height || null,

    encrypted: false,
    verified: true,

    originalFilename: file.name,
    originalBytes: file.size,

    mimeType: uploadFile.type || file.type || "application/octet-stream",

    compressed,
    reductionPercent,

    verification
  };
}

/* =========================================================
   12. UPLOAD MEDIA ĐÃ MÃ HÓA
   Nén -> Mã hóa -> Ký -> Upload -> Xác minh.
   ========================================================= */

export async function uploadMedia(
  file,
  {
    category,
    page
  } = {}
) {
  if (!(file instanceof File)) {
    throw new Error("MEDIA_FILE_INVALID");
  }

  validateMediaLocation(category, page);

  console.log("[Smartbook] Bắt đầu upload:", {
    name: file.name,
    type: file.type,
    size: file.size
  });

  // Bước 1: Nén ảnh trước khi mã hóa.
  const compression = await compressImageForUpload(file);

  const uploadFile = compression.file;

  console.log("[Smartbook] Kết quả nén:", {
    originalBytes: compression.originalBytes,
    uploadedBytes: compression.uploadedBytes,
    compressed: compression.compressed,
    reductionPercent: compression.reductionPercent
  });

  // Bước 2: Mã hóa bằng Master Key của Vault.
  const encryptedResult = await encryptMediaFile(
    uploadFile,
    {
      category,
      page
    }
  );

  // Tên vật lý không chứa tên tệp gốc.
  const encryptedFile = new File(
    [encryptedResult.encryptedBlob],
    `${encryptedResult.mediaId}.sbenc`,
    {
      type: "application/octet-stream"
    }
  );

  console.log("[Smartbook] Media đã mã hóa:", {
    mediaId: encryptedResult.mediaId,
    encryptedBytes: encryptedFile.size,
    algorithm: encryptedResult.encryption.algorithm
  });

  // Bước 3: Xin chữ ký RAW từ Worker.
  const signed = await requestMediaUpload({
    category,
    page,
    fileName: encryptedFile.name,
    encrypted: true
  });

  if (
    signed.resourceType !== "raw" ||
    signed.encrypted !== true
  ) {
    throw new Error("MEDIA_ENCRYPTED_UPLOAD_CONFIG_INVALID");
  }

  // Bước 4: Upload ciphertext lên Cloudinary.
  const uploaded = await uploadToCloudinary(
    encryptedFile,
    signed
  );

  // Bước 5: Xác minh tài nguyên mã hóa.
  const verified = await verifyMedia({
    category,
    page,
    publicId: uploaded.public_id,
    secureUrl: uploaded.secure_url,
    encrypted: true
  });

  // Bước 6: Trả metadata để ứng dụng lưu cùng bản ghi media.
  return {
    success: true,

    category,
    page,

    url: uploaded.secure_url,
    secureUrl: uploaded.secure_url,

    publicId: uploaded.public_id,

    resourceType: uploaded.resource_type,
    format: uploaded.format,

    bytes: uploaded.bytes,

    // Không có width/height vì Cloudinary lưu RAW.
    width: null,
    height: null,

    originalFilename: file.name,

    originalBytes: compression.originalBytes,
    compressed: compression.compressed,
    reductionPercent: compression.reductionPercent || 0,

    encrypted: true,

    encryption: {
      ...encryptedResult.encryption
    },

    verified: true,

    verification: verified.media || null
  };
}

/* =========================================================
   12B. UPLOAD MEDIA CHIA SẺ CHO SMARTBOOK EXPLORE
   Media công khai không mã hóa Vault để mọi thành viên
   được cấp quyền infor có thể xem. Worker vẫn ký và xác minh
   owner_uid, page và category trên Cloudinary.
   ========================================================= */

export async function uploadExploreMedia(
  file,
  { category } = {}
) {
  if (!(file instanceof File)) {
    throw new Error("MEDIA_FILE_INVALID");
  }

  if (!["image", "video"].includes(category)) {
    throw new Error("MEDIA_CATEGORY_INVALID");
  }

  if (
    category === "image" && !file.type.startsWith("image/") ||
    category === "video" && !file.type.startsWith("video/")
  ) {
    throw new Error("MEDIA_FILE_TYPE_INVALID");
  }

  const uid = getCurrentMediaUid();
  let uploadFile = file;
  let compression = {
    originalBytes: file.size,
    compressed: false,
    reductionPercent: 0
  };

  if (category === "image") {
    const result = await compressImageForUpload(file);
    uploadFile = result.file;
    compression = result;
  }

  const signed = await requestMediaUpload({
    category,
    page: "infor",
    fileName: uploadFile.name,
    encrypted: false
  });

  if (
    !signed ||
    signed.encrypted !== false ||
    signed.resourceType !== (category === "image" ? "image" : "video")
  ) {
    throw new Error("EXPLORE_MEDIA_SIGNATURE_INVALID");
  }

  const uploaded = await uploadToCloudinary(uploadFile, signed);

  if (!uploaded?.public_id || !uploaded?.secure_url) {
    throw new Error("EXPLORE_MEDIA_UPLOAD_FAILED");
  }

  const verified = await verifyMedia({
    category,
    page: "infor",
    publicId: uploaded.public_id,
    secureUrl: uploaded.secure_url,
    encrypted: false
  });

  if (verified?.success !== true) {
    throw new Error("EXPLORE_MEDIA_VERIFY_FAILED");
  }

  return {
    category,
    page: "infor",
    ownerUid: uid,
    publicId: verified.media?.publicId || uploaded.public_id,
    secureUrl: verified.media?.secureUrl || uploaded.secure_url,
    url: verified.media?.secureUrl || uploaded.secure_url,
    resourceType: uploaded.resource_type,
    format: uploaded.format || "",
    bytes: uploaded.bytes || uploadFile.size,
    width: uploaded.width || null,
    height: uploaded.height || null,
    originalFilename: file.name,
    originalBytes: compression.originalBytes,
    compressed: compression.compressed,
    reductionPercent: compression.reductionPercent || 0,
    encrypted: false,
    verified: true
  };
}

/* =========================================================
   13. TẢI VÀ GIẢI MÃ MEDIA
   Media cũ: trả Blob trực tiếp.
   Media mới: tải ciphertext rồi giải mã bằng Vault.
   ========================================================= */

export async function downloadMedia(media) {
  if (!media || !(media.secureUrl || media.url)) {
    throw new Error("MEDIA_DATA_INVALID");
  }

  const secureUrl = media.secureUrl || media.url;

  const response = await fetch(secureUrl, {
    method: "GET",
    cache: "no-store"
  });

  if (!response.ok) {
    throw new Error("MEDIA_DOWNLOAD_FAILED");
  }

  const encryptedBytes = await response.arrayBuffer();

  // Media cũ chưa mã hóa: giữ khả năng đọc tương thích.
  if (media.encrypted !== true || !media.encryption) {
    return new Blob(
      [encryptedBytes],
      {
        type: media.mimeType || "application/octet-stream"
      }
    );
  }

  // Media mới: bắt buộc Vault đang mở.
  return await decryptMediaBlob(
    encryptedBytes,
    media
  );
}

/* =========================================================
   14. TẠO OBJECT URL ĐỂ HIỂN THỊ MEDIA
   ========================================================= */

export async function createMediaObjectURL(media) {
  const blob = await downloadMedia(media);

  return URL.createObjectURL(blob);
}

/* =========================================================
   15. XÓA MEDIA QUA WORKER
   ========================================================= */

export async function deleteMedia({
  category,
  page,
  publicId,
  secureUrl,
  encrypted = false
}) {
  validateMediaLocation(category, page);

  if (!publicId || !secureUrl) {
    throw new Error("MEDIA_DATA_INVALID");
  }

  const result = await callMediaWorker(
    "/media/delete",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        category,
        page,
        publicId,
        secureUrl,
        encrypted
      })
    }
  );

  return {
    success: true,
    deleted: true,
    publicId,
    resourceType: result.media?.resourceType || null
  };
}

/* =========================================================
   16. EXPORT API DÙNG CHUNG
   ========================================================= */
export const MediaAPI = {
  requestMediaUpload,
  verifyMedia,
  uploadMedia,
  uploadExploreMedia,
  uploadChatAvatar,
  uploadChatMedia,
  downloadMedia,
  createMediaObjectURL,
  deleteMedia
};
