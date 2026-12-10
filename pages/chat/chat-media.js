
/* =========================================================
   SMARTBOOK CHAT - MEDIA MODULE
   Quản lý gửi và hiển thị ảnh, video, tệp trong Chat.

   - Upload qua MediaAPI hiện tại.
   - Media được mã hóa bằng Vault trước khi upload.
   - Gửi metadata qua smartbook-chat-media-api.
   - Không ghi Firestore trực tiếp từ trình duyệt.
   - Giải mã media khi hiển thị.
   - Thu hồi Object URL khi đổi phòng hoặc rời trang.
========================================================= */

import { auth } from "../../js/firebase-config.js";
import * as MediaAPIExports from "../../js/media-api.js";

// Hỗ trợ cả trường hợp media-api.js export trực tiếp các hàm
// và trường hợp export một đối tượng MediaAPI.
const MediaAPI = MediaAPIExports.MediaAPI || MediaAPIExports;

const CHAT_MEDIA_API =
  "https://smartbook-chat-media-api.truongthanh10101971.workers.dev";

// Tên input và category tương ứng.
const CHAT_MEDIA_INPUTS = {
  image: "chat-image-input",
  video: "chat-video-input",
  file: "chat-file-input"
};

/* =========================================================
   1. GỬI TIN NHẮN MEDIA QUA WORKER
========================================================= */

/**
 * Gửi media vào phòng Chat chung hoặc Chat riêng.
 * UID và quyền gửi được Worker xác minh từ ID Token.
 */
export async function sendChatMediaMessage({
  type,
  roomId,
  text = "",
  replyTo = null,
  media
}) {
  const user = auth.currentUser;

  if (!user) {
    throw new Error("CHAT_MEDIA_AUTH_REQUIRED");
  }

  if (!type || !roomId || !media) {
    throw new Error("CHAT_MEDIA_DATA_REQUIRED");
  }

  const idToken = await user.getIdToken();

  const response = await fetch(
    `${CHAT_MEDIA_API}/media/send`,
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${idToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        type,
        roomId,
        text: String(text || "").trim(),
        replyTo: replyTo || null,
        media: [media]
      })
    }
  );

  let result = {};

  try {
    result = await response.json();
  } catch {
    throw new Error("CHAT_MEDIA_INVALID_SERVER_RESPONSE");
  }

  if (!response.ok || !result.success) {
    throw new Error(
      result.message ||
      result.error ||
      "CHAT_MEDIA_SEND_FAILED"
    );
  }

  return result;
}


/* =========================================================
   2. THU HỒI TIN NHẮN CÓ MEDIA
========================================================= */

/**
 * Worker tự đọc tin nhắn, xác minh quyền thu hồi,
 * xác minh media thuộc tin nhắn rồi mới xử lý xóa.
 *
 * Không nhận publicId từ trình duyệt để tự ý xóa Cloudinary.
 */
export async function recallChatMediaMessage({
  type,
  roomId,
  messageId
}) {
  const user = auth.currentUser;

  if (!user) {
    throw new Error("CHAT_MEDIA_AUTH_REQUIRED");
  }

  if (!type || !roomId || !messageId) {
    throw new Error("CHAT_MEDIA_RECALL_DATA_REQUIRED");
  }

  const idToken = await user.getIdToken();

  const response = await fetch(
    `${CHAT_MEDIA_API}/media/recall`,
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${idToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        type,
        roomId,
        messageId
      })
    }
  );

  let result = {};

  try {
    result = await response.json();
  } catch {
    throw new Error("CHAT_MEDIA_INVALID_SERVER_RESPONSE");
  }

  if (!response.ok || !result.success) {
    throw new Error(
      result.message ||
      result.error ||
      "CHAT_MEDIA_RECALL_FAILED"
    );
  }

  return result;
}


/* =========================================================
   3. KHỞI TẠO BỘ QUẢN LÝ MEDIA
========================================================= */

export function createChatMediaManager({
  getCurrentUser,
  getCurrentType,
  getCurrentRoomId,
  getReplyPayload,
  clearReply,
  setStatus,
  setSending
}) {
let eventController = null;
let renderVersion = 0;
let destroyed = false;
let uploading = false;

  // Lưu Object URL đã tạo để thu hồi đúng lúc.
  const objectUrls = new Set();

  /* -------------------------------------------------------
     Thu hồi toàn bộ Object URL đang được sử dụng.
  ------------------------------------------------------- */
  function clearRenderedMedia() {
    renderVersion++;

    objectUrls.forEach(url => {
      URL.revokeObjectURL(url);
    });

    objectUrls.clear();
  }

  /* -------------------------------------------------------
     Bắt đầu một lượt render mới.
     Token giúp bỏ qua kết quả giải mã của lượt render cũ.
  ------------------------------------------------------- */
  function beginRender() {
    clearRenderedMedia();
    return renderVersion;
  }

  /* -------------------------------------------------------
     Tạo thông báo lỗi ngay trong khung media.
  ------------------------------------------------------- */
  function renderMediaError(host, message) {
    const error = document.createElement("div");

    error.className = "chat-media-error";
    error.textContent = message;

    host.appendChild(error);
  }

  /* -------------------------------------------------------
     Giải mã và hiển thị media của một tin nhắn.
     Media cũ hoặc tin nhắn đã thu hồi sẽ không được hiển thị.
  ------------------------------------------------------- */
  async function renderMessageMedia(mediaItems, host, token) {

console.log("[Chat Media Render]", {
  token,
  currentVersion: renderVersion,
  valid: token === renderVersion,
  mediaCount: Array.isArray(mediaItems)
    ? mediaItems.length
    : 0
});

    if (!host || token !== renderVersion) return;

    const items = Array.isArray(mediaItems)
      ? mediaItems
      : mediaItems
        ? [mediaItems]
        : [];

    if (!items.length) return;

    const wrapper = document.createElement("div");
    wrapper.className = "chat-message-media";

    host.appendChild(wrapper);

    for (const media of items) {
      if (token !== renderVersion) return;

      const item = document.createElement("div");
      item.className = "chat-media-item";

      try {
        if (
          typeof MediaAPI.createMediaObjectURL !== "function"
        ) {
          throw new Error("MEDIA_API_CREATE_URL_MISSING");
        }

        // MediaAPI tự tải và giải mã bằng Vault nếu media được mã hóa.
        const objectUrl =
          await MediaAPI.createMediaObjectURL(media);

        // Nếu người dùng đã chuyển phòng trong lúc giải mã,
        // không đưa media cũ vào giao diện.
        if (token !== renderVersion) {
          URL.revokeObjectURL(objectUrl);
          return;
        }

        objectUrls.add(objectUrl);

        const category = media.category || "file";
        const mimeType =
          media.encryption?.mimeType ||
          media.mimeType ||
          "application/octet-stream";

        const filename =
          media.originalFilename ||
          media.encryption?.originalFilename ||
          "smartbook-file";

        if (category === "image" || mimeType.startsWith("image/")) {
          const image = document.createElement("img");

          image.className = "chat-media-image";
          image.src = objectUrl;
          image.alt = filename;
          image.loading = "lazy";

          item.appendChild(image);

        } else if (
          category === "video" ||
          mimeType.startsWith("video/")
        ) {
          const video = document.createElement("video");

          video.className = "chat-media-video";
          video.src = objectUrl;
          video.controls = true;
          video.preload = "metadata";

          item.appendChild(video);

        } else {
          const link = document.createElement("a");

          link.className = "chat-media-file";
          link.href = objectUrl;
          link.download = filename;
          link.textContent = `📎 ${filename}`;

          item.appendChild(link);
        }

        wrapper.appendChild(item);

      } catch (error) {
        console.error(
          "[Smartbook Chat Media] Không thể hiển thị media:",
          error
        );

        if (token !== renderVersion) return;

        renderMediaError(
          item,
          "Không thể mở tệp. Kiểm tra trạng thái mở khóa Vault."
        );

        wrapper.appendChild(item);
      }
    }
  }

  /* -------------------------------------------------------
     Chuyển kết quả upload thành metadata được phép gửi lên
     Chat Worker. Không gửi dữ liệu nhị phân qua Firestore.
  ------------------------------------------------------- */
  /* -------------------------------------------------------
   Chuẩn hóa metadata media mới không mã hóa.
   Vẫn hỗ trợ metadata V1 cũ khi hiển thị tin nhắn.
------------------------------------------------------- */
function buildMediaMetadata(uploaded, file, category) {
  if (
    !uploaded ||
    uploaded.verified !== true ||
    uploaded.encrypted !== false ||
    !uploaded.publicId ||
    !uploaded.secureUrl
  ) {
    throw new Error("CHAT_MEDIA_UPLOAD_NOT_VERIFIED");
  }

  const resourceTypes = {
    image: "image",
    video: "video",
    file: "raw"
  };

  if (uploaded.resourceType !== resourceTypes[category]) {
    throw new Error("CHAT_MEDIA_RESOURCE_TYPE_INVALID");
  }

  return {
    category,
    page: "chat",

    originalFilename: uploaded.originalFilename || file.name,
    mimeType: uploaded.mimeType || file.type || "application/octet-stream",

    bytes: uploaded.bytes || 0,
    originalBytes: uploaded.originalBytes || file.size,

    compressed: uploaded.compressed === true,
    reductionPercent: uploaded.reductionPercent || 0,

    secureUrl: uploaded.secureUrl,
    publicId: uploaded.publicId,

    resourceType: uploaded.resourceType,
    format: uploaded.format || "",

    encrypted: false
  };
}

  /* -------------------------------------------------------
     Upload một tệp và gửi vào phòng hiện tại.
     Nếu gửi thất bại sau khi upload, thử xóa asset vừa tạo.
  ------------------------------------------------------- */
  async function uploadAndSend(file, category) {
  if (destroyed || !file || uploading) return;

    if (typeof MediaAPI.uploadChatMedia !== "function") {
  setStatus?.("MediaAPI chưa có hàm uploadChatMedia.", true);
  return;
}

    const user = getCurrentUser?.();
    const type = getCurrentType?.();
    const roomId = getCurrentRoomId?.();

    if (!user || !auth.currentUser) {
      setStatus?.("Vui lòng đăng nhập để gửi tệp.", true);
      return;
    }

    if (auth.currentUser.uid !== user.uid || !roomId) {
      setStatus?.("Phòng Chat chưa sẵn sàng.", true);
      return;
    }

    if (
      category === "image" &&
      !file.type.startsWith("image/")
    ) {
      setStatus?.("Tệp được chọn không phải hình ảnh.", true);
      return;
    }

    if (
      category === "video" &&
      !file.type.startsWith("video/")
    ) {
      setStatus?.("Tệp được chọn không phải video.", true);
      return;
    }

    let uploaded = null;
    let mediaMetadata = null;
    uploading = true;
    setSending?.(true);

    try {
      setStatus?.(
  category === "image"
    ? "Đang nén ảnh và tải lên Cloudinary..."
    : "Đang tải tệp lên Cloudinary..."
);

// Chat media mới không mã hóa bằng Vault.
uploaded = await MediaAPI.uploadChatMedia(file, {
  category
});

      mediaMetadata = buildMediaMetadata(
        uploaded,
        file,
        category
      );

      // Không gửi nhầm tệp vào phòng khác nếu người dùng
      // đã chuyển phòng trong lúc upload.
      if (
        destroyed ||
        auth.currentUser?.uid !== user.uid ||
        getCurrentUser?.()?.uid !== user.uid ||
        getCurrentType?.() !== type ||
        getCurrentRoomId?.() !== roomId
      ) {
        throw new Error("CHAT_MEDIA_ROOM_CHANGED");
      }

      const input = document.getElementById(
        "chat-message-input"
      );

      const messageText = input?.value?.trim() || "";
      const replyTo = getReplyPayload?.() || null;

      setStatus?.("Đang gửi tin nhắn media...");

      await sendChatMediaMessage({
        type,
        roomId,
        text: messageText,
        replyTo,
        media: mediaMetadata
      });

      // Chỉ xóa nội dung nhập nếu người dùng chưa thay đổi
      // nội dung trong thời gian upload.
      if (input && input.value.trim() === messageText) {
        input.value = "";
      }

      clearReply?.();
      setStatus?.("");

    } catch (error) {
      console.error(
        "[Smartbook Chat Media] Lỗi gửi media:",
        error
      );

      // Nếu asset đã upload nhưng không gửi được tin nhắn,
      // thử xóa asset để tránh Cloudinary tồn tại tệp mồ côi.
      if (
  uploaded?.verified === true &&
  uploaded.publicId &&
  uploaded.secureUrl &&
  uploaded.resourceType &&
  typeof MediaAPI.deleteMedia === "function"
) {
        try {
          await MediaAPI.deleteMedia({
  category,
  page: "chat",
  publicId: uploaded.publicId,
  secureUrl: uploaded.secureUrl,
  encrypted: false
});
        } catch (cleanupError) {
          console.error(
            "[Smartbook Chat Media] Không thể dọn asset:",
            cleanupError
          );
        }
      }

      const message = error?.message || "";

      setStatus?.(
        message === "CHAT_MEDIA_ROOM_CHANGED"
          ? "Phòng Chat đã thay đổi. Tệp chưa được gửi."
          : message.includes("VAULT")
 	    ? "Không thể mở media cũ. Kiểm tra trạng thái Vault."
            : "Không gửi được media. Vui lòng thử lại.",
        true
      );

    } finally {
  uploading = false;
  setSending?.(false);
}
  }

  /* -------------------------------------------------------
     Gắn sự kiện cho ba nút đính kèm đã có trong chat.html.
  ------------------------------------------------------- */
  function bindEvents() {
    // Hủy sự kiện cũ nếu module được khởi tạo lại.
    eventController?.abort();
    eventController = new AbortController();

    const signal = eventController.signal;

    Object.entries(CHAT_MEDIA_INPUTS).forEach(
      ([category, inputId]) => {
        const buttonId = `chat-attach-${category}`;
        const button = document.getElementById(buttonId);
        const input = document.getElementById(inputId);

        button?.addEventListener(
          "click",
          () => input?.click(),
          { signal }
        );

        input?.addEventListener(
          "change",
          async () => {
            const file = input.files?.[0] || null;

            // Cho phép chọn lại chính tệp vừa gửi.
            input.value = "";

            if (!file) return;

            await uploadAndSend(file, category);
          },
          { signal }
        );
      }
    );
  }

  /* -------------------------------------------------------
     Hủy toàn bộ tài nguyên khi rời trang Chat.
  ------------------------------------------------------- */
  function destroy() {
    destroyed = true;

    eventController?.abort();
    eventController = null;

    clearRenderedMedia();
  }

  return {
    bindEvents,
    beginRender,
    renderMessageMedia,
    clearRenderedMedia,
    destroy
  };
}
