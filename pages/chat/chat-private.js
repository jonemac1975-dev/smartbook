
/* =========================================================
   SMARTBOOK CHAT - PRIVATE CHAT MANAGER
   Quản lý:
   - Tạo ID phòng riêng ổn định.
   - Mở phòng Chat chung.
   - Mở phòng Chat riêng.
   - Chuyển đổi phòng và quản lý listener tin nhắn.
========================================================= */

import { listenChatMessages } from "./chat-messages.js";

/**
 * Khởi tạo bộ quản lý phòng Chat.
 * Các hàm giao diện và trạng thái được truyền từ chat.js.
 */
export function createPrivateChatManager({
  db,
  markRoomRead,
  getCurrentUser,
  getMembers,
  getCurrentType,
  getCurrentRoomId,
  setRoomState,
  stopMessageListener,
  setMessageUnsubscribe,
  setMemberListExpanded,
  updateHeader,
  updateActiveMember,
  setBackButton,
  renderEmptyMessage,
  renderMessages,
  setStatus
}) {

  // Tạo ID ổn định từ hai UID.
  function createPrivateId(uidA, uidB) {
    return [uidA, uidB].sort().join("_");
  }

  // Ẩn màn hình chào mừng khi mở phòng.
  function hideWelcome() {
    const welcome = document.querySelector(
      ".chat-welcome-state"
    );

    if (welcome) welcome.hidden = true;
  }

 
  // Đăng ký listener cho một phòng.
  // Mỗi lần mở phòng mới sẽ tạo một phiên listener riêng.
  let listenerVersion = 0;

  function listenRoom(type, roomId, maxMessages) {
    const listeningRoomId = roomId;
    const currentVersion = ++listenerVersion;

    const unsubscribe = listenChatMessages({
      db,
      type,
      roomId,
      maxMessages,

      onMessages: snapshot => {
        // Bỏ qua callback của listener cũ.
        if (currentVersion !== listenerVersion) return;

        // Kiểm tra đúng loại phòng và ID phòng.
        if (getCurrentType() !== type) return;
        if (getCurrentRoomId() !== listeningRoomId) return;

        renderMessages(snapshot);
        setStatus("");

        setBackButton(type === "private");
      },

      onError: error => {
        if (currentVersion !== listenerVersion) return;

        if (getCurrentType() !== type) return;
        if (getCurrentRoomId() !== listeningRoomId) return;

        console.error(
          "[Smartbook Chat] Lỗi tải tin nhắn:",
          error
        );

        setStatus(
          type === "private"
            ? "Không thể tải tin nhắn riêng. Vui lòng kiểm tra Firestore Rules."
            : "Không thể tải tin nhắn Chat chung.",
          true
        );
      }
    });

    setMessageUnsubscribe(unsubscribe);
  }


  // Mở phòng Chat chung.
  function openGeneral() {
    const user = getCurrentUser();

    if (!user) return;

    stopMessageListener();

    setMemberListExpanded(false);

    setRoomState({
      type: "general",
      target: null,
      roomId: "general"
    });

    // Đánh dấu Chat chung đã đọc.
    markRoomRead?.("general", "general");
    hideWelcome();
    updateHeader("Chat chung");
    updateActiveMember();
    setBackButton(false);

    renderEmptyMessage("Đang tải tin nhắn...");

    listenRoom("general", "general", 100);
  }

  // Mở phòng Chat riêng với thành viên được chọn.
  function openPrivate(targetUid) {
    const user = getCurrentUser();

    if (!user || !targetUid) return;

    const target = getMembers().find(
      member => member.uid === targetUid
    );

    if (!target) {
      console.warn(
        "[Smartbook Chat] Không tìm thấy thành viên:",
        targetUid
      );
      return;
    }

    // Không cho phép tự mở phòng chat với chính mình.
    if (target.uid === user.uid) return;

    stopMessageListener();

    setMemberListExpanded(false);

    const roomId = createPrivateId(
      user.uid,
      target.uid
    );

    setRoomState({
      type: "private",
      target,
      roomId
    });
    
	// Đánh dấu phòng riêng đã đọc.
    markRoomRead?.("private", roomId);

    hideWelcome();
    updateHeader(
      target.displayName,
      target.avatarUrl
    );

    updateActiveMember();
    setBackButton(true);

    renderEmptyMessage("Đang tải tin nhắn...");

    listenRoom("private", roomId, 200);
  }

  return {
    createPrivateId,
    openGeneral,
    openPrivate
  };
}
