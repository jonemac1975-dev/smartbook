
/* =========================================================
   SMARTBOOK CHAT - MESSAGES MODULE
   Quản lý gửi và nhận tin nhắn qua Firestore.

   Nhiệm vụ:
   - Lắng nghe tin nhắn Chat chung.
   - Lắng nghe tin nhắn Chat riêng.
   - Gửi tin nhắn văn bản.
   - Trả về unsubscribe để chat.js quản lý vòng đời.

   Không phụ thuộc HTML hoặc giao diện.
========================================================= */

import { collection, query, orderBy, limit, onSnapshot} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-firestore.js";
import { auth } from "../../js/firebase-config.js";

/* =========================================================
   1. LẮNG NGHE TIN NHẮN
========================================================= */

/**
 * Đăng ký listener tin nhắn của một phòng.
 *
 * @param {Object} options
 * @param {Object} options.db Firestore instance.
 * @param {"general"|"private"} options.type Loại phòng.
 * @param {string} options.roomId ID phòng riêng nếu là private.
 * @param {number} options.maxMessages Số tin nhắn tối đa.
 * @param {Function} options.onMessages Callback khi có dữ liệu.
 * @param {Function} options.onError Callback khi có lỗi.
 *
 * @returns {Function} Hàm hủy listener.
 */
export function listenChatMessages({
  db,
  type,
  roomId = null,
  maxMessages = 100,
  onMessages,
  onError
}) {
  if (!db) {
    throw new Error("CHAT_MESSAGES_DB_REQUIRED");
  }

  let messagesCollection;

  if (type === "general") {
    messagesCollection = collection(db, "chatMessages");

  } else if (type === "private" && roomId) {
    messagesCollection = collection(
      db,
      "privateChats",
      roomId,
      "messages"
    );

  } else {
    throw new Error("CHAT_MESSAGES_INVALID_ROOM");
  }

  const messagesQuery = query(
    messagesCollection,
    orderBy("createdAt", "asc"),
    limit(maxMessages)
  );

  return onSnapshot(
    messagesQuery,

    snapshot => {
      onMessages?.(snapshot);
    },

    error => {
      console.error(
        "[Chat Messages] Lỗi listener:",
        error
      );

      onError?.(error);
    }
  );
}


/* =========================================================
   2. GỬI TIN NHẮN VĂN BẢN
========================================================= */

/**
 * Gửi tin nhắn vào Chat chung hoặc Chat riêng.
 *
 * @param {Object} options
 * @param {Object} options.db Firestore instance.
 * @param {"general"|"private"} options.type Loại phòng.
 * @param {string} options.roomId ID phòng riêng.
 * @param {Object} options.sender Thông tin người gửi.
 * @param {string} options.text Nội dung tin nhắn.
 *
 * @returns {Promise<string>} ID tin nhắn vừa gửi.
 */

/* =========================================================
   GỬI TIN NHẮN QUA SMARTBOOK CHAT API
   - Không ghi Firestore trực tiếp từ trình duyệt.
   - Firebase ID Token được gửi đến Cloudflare Worker.
   - Worker trung tâm xác minh quyền và ghi tin nhắn.
   ========================================================= */

export async function sendChatMessage({
  db,
  type,
  roomId,
  sender,
  text,
  replyTo = null
}) {
  // Kiểm tra người dùng đang đăng nhập.
  const user = auth.currentUser;

  if (!user) {
    throw new Error("Anh cần đăng nhập để gửi tin nhắn.");
  }

  // Kiểm tra nội dung tin nhắn.
  const messageText = String(text || "").trim();

  if (!messageText) {
    throw new Error("Nội dung tin nhắn đang trống.");
  }

  // Lấy Firebase ID Token mới nhất.
  const idToken = await user.getIdToken();

  // Gửi yêu cầu đến Smartbook Chat API.
  const response = await fetch(
    "https://smartbook-chat-api.truongthanh10101971.workers.dev/messages/send",
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${idToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        type,
        roomId,
        text: messageText,
        replyTo: replyTo || null
      })
    }
  );

  // Đọc kết quả từ Worker.
  const result = await response.json();

  if (!response.ok || !result.success) {
    throw new Error(
      result.message || result.error || "Không gửi được tin nhắn."
    );
  }

  return result;
}


/* =========================================================
   THU HỒI TIN NHẮN QUA SMARTBOOK CHAT API
   - Không xóa document khỏi Firestore.
   - Worker xác minh người gửi hoặc quyền Admin.
   - Giữ nguyên lịch sử và thời điểm gửi tin nhắn.
   ========================================================= */

export async function recallChatMessage({
  type,
  roomId,
  messageId
}) {
  // Kiểm tra tài khoản đang đăng nhập.
  const user = auth.currentUser;

  if (!user) {
    throw new Error("Anh cần đăng nhập để thu hồi tin nhắn.");
  }

  // Kiểm tra dữ liệu cần thiết.
  if (!type || !roomId || !messageId) {
    throw new Error("Thiếu thông tin tin nhắn cần thu hồi.");
  }

  // Lấy Firebase ID Token.
  const idToken = await user.getIdToken();

  // Gửi yêu cầu thu hồi đến Chat Worker.
  const response = await fetch(
    "https://smartbook-chat-api.truongthanh10101971.workers.dev/messages/recall",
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

  // Đọc kết quả trả về.
  const result = await response.json();

  if (!response.ok || !result.success) {
    throw new Error(
      result.message || result.error || "Không thu hồi được tin nhắn."
    );
  }

  return result;
}

/**
 * Like / Unlike tin nhắn thông qua Smartbook Chat Worker.
 * Worker tự xác định UID từ Firebase ID Token.
 * Không ghi Firestore trực tiếp từ trình duyệt.
 */
export async function likeChatMessage({ type, roomId, messageId }) {
  const user = auth.currentUser;

  if (!user) {
    throw new Error("Anh cần đăng nhập để Like tin nhắn.");
  }

  if (!type || !roomId || !messageId) {
    throw new Error("Thiếu thông tin tin nhắn cần Like.");
  }

  const idToken = await user.getIdToken();

  const response = await fetch(
    "https://smartbook-chat-api.truongthanh10101971.workers.dev/messages/like",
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

  const result = await response.json();

  if (!response.ok || !result.success) {
    throw new Error(
      result.message ||
      result.error ||
      "Không thể Like tin nhắn."
    );
  }

  return result;
}