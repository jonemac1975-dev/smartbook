
/* =========================================================
   SMARTBOOK - CHAT UNREAD TRACKER
   Theo dõi tin nhắn chưa đọc trên toàn ứng dụng.
   - 1 phòng chung.
   - Các phòng riêng với thành viên được phép Chat.
   - Trạng thái đọc lưu trên Worker theo UID.
   - Không đếm tin nhắn do chính mình gửi.
========================================================= */

import {
  collection,
  query,
  where,
  orderBy,
  onSnapshot,
  Timestamp
} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-firestore.js";

const CHAT_API =
  "https://smartbook-chat-api.truongthanh10101971.workers.dev";

export function startChatUnreadTracker({
  db,
  user,
  onCount
}) {
  if (!db || !user) {
    throw new Error("CHAT_UNREAD_DB_OR_USER_REQUIRED");
  }

  let active = true;
  let totalUnread = 0;

  const roomUnsubscribers = new Map();
  const roomCounts = new Map();
  const readStates = new Map();

  // Gửi yêu cầu đến Chat Worker bằng Firebase ID Token.
  async function chatApi(path, options = {}) {
    const idToken = await user.getIdToken();

    const response = await fetch(`${CHAT_API}${path}`, {
      method: options.method || "GET",
      headers: {
        "Authorization": `Bearer ${idToken}`,
        ...(options.body
          ? { "Content-Type": "application/json" }
          : {})
      },
      ...(options.body
        ? { body: JSON.stringify(options.body) }
        : {})
    });

    const result = await response.json();

    if (!response.ok || !result.success) {
      throw new Error(
        result.message ||
        result.error ||
        `CHAT_API_ERROR_${response.status}`
      );
    }

    return result;
  }

  // Cập nhật tổng số tin chưa đọc trên menu.
  function updateTotal() {
    totalUnread = 0;

    for (const count of roomCounts.values()) {
      totalUnread += count;
    }

    if (active) {
      onCount?.(totalUnread);
    }
  }

  // Hủy listener cũ của một phòng.
  function stopRoomListener(roomKey) {
    const unsubscribe = roomUnsubscribers.get(roomKey);

    if (unsubscribe) {
      unsubscribe();
      roomUnsubscribers.delete(roomKey);
    }
  }

  // Đăng ký theo dõi tin nhắn chưa đọc của một phòng.
  function listenRoom(room) {
    if (!active) return;

    const {
      type,
      roomId,
      roomKey
    } = room;

    stopRoomListener(roomKey);

    const lastReadAt = Number(
      readStates.get(roomKey) || 0
    );

    if (!lastReadAt) {
      roomCounts.set(roomKey, 0);
      updateTotal();
      return;
    }

    const messagesCollection = type === "general"
      ? collection(db, "chatMessages")
      : collection(
          db,
          "privateChats",
          roomId,
          "messages"
        );

    const messagesQuery = query(
      messagesCollection,
      where(
        "createdAt",
        ">",
        Timestamp.fromMillis(lastReadAt)
      ),
      orderBy("createdAt", "asc")
    );

    const unsubscribe = onSnapshot(
      messagesQuery,

      snapshot => {
        if (!active) return;

        let unread = 0;

        snapshot.forEach(document => {
          const message = document.data() || {};

          // Không tính tin nhắn do chính mình gửi.
          if (message.senderId === user.uid) return;

          // Không tính tin nhắn đã thu hồi.
          if (message.recalled === true) return;

          unread++;
        });

        roomCounts.set(roomKey, unread);
        updateTotal();
      },

      error => {
        console.error(
          "[Chat Unread] Lỗi theo dõi phòng:",
          roomKey,
          error
        );
      }
    );

    roomUnsubscribers.set(roomKey, unsubscribe);
  }

  // Ghi nhận một phòng đã đọc trên Worker.
  async function initializeReadState(room) {
    const result = await chatApi(
      "/read-state/mark",
      {
        method: "POST",
        body: {
          type: room.type,
          roomId: room.roomId
        }
      }
    );

    const timestamp = Number(result.lastReadAt);

    if (!timestamp) {
      throw new Error("CHAT_READ_TIMESTAMP_INVALID");
    }

    readStates.set(room.roomKey, timestamp);

    return timestamp;
  }

  // Khi người dùng mở phòng Chat, cập nhật listener
  // theo mốc đọc mới do Worker trả về.
  async function handleRoomRead(event) {
    const detail = event.detail || {};

    const { type, roomId, lastReadAt } = detail;

    if (
      !active ||
      !["general", "private"].includes(type) ||
      !roomId
    ) {
      return;
    }

    const roomKey = type === "general"
      ? "general"
      : `private_${roomId}`;

    const timestamp = Number(lastReadAt);

    if (!timestamp) return;

    readStates.set(roomKey, timestamp);

    const room = {
      type,
      roomId,
      roomKey
    };

    listenRoom(room);
  }

  window.addEventListener(
    "smartbook:chat-room-read",
    handleRoomRead
  );

  // Khởi tạo danh sách phòng và listener.
  async function initialize() {
    try {
      // Đọc danh sách thành viên được phép Chat.
      const memberResult = await chatApi("/members");

      if (!active) return;

      const members = Array.isArray(memberResult.members)
        ? memberResult.members
        : [];

      // Đọc trạng thái đã đọc trên Worker.
      const stateResult = await chatApi("/read-state");

      if (!active) return;

      const savedRooms =
        stateResult.rooms &&
        typeof stateResult.rooms === "object"
          ? stateResult.rooms
          : {};

      // Phòng chung.
      const rooms = [
        {
          type: "general",
          roomId: "general",
          roomKey: "general"
        }
      ];

      // Tạo ID ổn định cho từng phòng riêng.
      members.forEach(member => {
        if (!member?.uid || member.uid === user.uid) {
          return;
        }

        const roomId = [
          user.uid,
          member.uid
        ].sort().join("_");

        rooms.push({
          type: "private",
          roomId,
          roomKey: `private_${roomId}`
        });
      });

      // Khởi tạo mốc đọc cho phòng chưa có dữ liệu.
      // Nhờ đó tin nhắn cũ trước lần triển khai
      // không bị tính thành tin chưa đọc.
      for (const room of rooms) {
        if (!active) return;

        const savedState = savedRooms[room.roomKey];
        const savedTimestamp = Number(
          savedState?.lastReadAt || 0
        );

        if (savedTimestamp > 0) {
          readStates.set(
            room.roomKey,
            savedTimestamp
          );
        } else {
          await initializeReadState(room);
        }
      }

      if (!active) return;

      // Bắt đầu theo dõi tất cả phòng.
      rooms.forEach(listenRoom);
      
    } catch (error) {
      console.error(
        "[Chat Unread] Không thể khởi động:",
        error
      );

      if (active) {
        onCount?.(0);
      }
    }
  }

  initialize();

  // Hàm dừng toàn bộ listener khi đăng xuất.
  return function stopChatUnreadTracker() {
    active = false;

    window.removeEventListener(
      "smartbook:chat-room-read",
      handleRoomRead
    );

    for (const unsubscribe of roomUnsubscribers.values()) {
      unsubscribe();
    }

    roomUnsubscribers.clear();
    roomCounts.clear();
    readStates.clear();

    onCount?.(0);
  };
}
