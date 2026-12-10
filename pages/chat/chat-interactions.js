/* =========================================================
   SMARTBOOK CHAT - INTERACTIONS MODULE
   - Reply: trả lời tin nhắn.
   - Recall: thu hồi tin nhắn qua Worker.
   - Like: Like / Unlike tin nhắn qua Worker.
   - Không ghi Firestore trực tiếp từ trình duyệt.
   ========================================================= */

export function createChatInteractions({
  messageListId = "chat-message-list",
  inputWrapId = "chat-message-input-wrap",
  getCurrentUser = () => null,
  getCurrentType = () => "general",
  getCurrentRoomId = () => null,
  onRecall = null,
  onLike = null
} = {}) {
  let replyTarget = null;

  // Theo dõi các tin nhắn đang được xử lý.
  let recallingMessages = new Set();
  let likingMessages = new Set();

  const messageList = document.getElementById(messageListId);
  const inputWrap = document.getElementById(inputWrapId);

  let replyPreview = null;

  // Tạo khu vực hiển thị tin nhắn đang được trả lời.
  function createReplyPreview() {
    if (!inputWrap || replyPreview) return;

    replyPreview = document.createElement("div");
    replyPreview.className = "chat-reply-preview";
    replyPreview.hidden = true;

    const content = document.createElement("div");
    content.className = "chat-reply-preview-content";

    const title = document.createElement("div");
    title.className = "chat-reply-preview-title";
    title.textContent = "Đang trả lời";

    const text = document.createElement("div");
    text.className = "chat-reply-preview-text";

    content.append(title, text);

    const cancelButton = document.createElement("button");
    cancelButton.type = "button";
    cancelButton.className = "chat-reply-cancel";
    cancelButton.textContent = "×";
    cancelButton.title = "Hủy trả lời";

    cancelButton.addEventListener("click", clearReply);

    replyPreview.append(content, cancelButton);

    inputWrap.parentElement.insertBefore(replyPreview, inputWrap);
  }

  // Hiển thị nội dung tin nhắn đang được trả lời.
  function renderReplyPreview() {
    createReplyPreview();

    if (!replyPreview) return;

    if (!replyTarget) {
      replyPreview.hidden = true;
      return;
    }

    replyPreview.querySelector(
      ".chat-reply-preview-title"
    ).textContent = `Đang trả lời ${replyTarget.senderName}`;

    replyPreview.querySelector(
      ".chat-reply-preview-text"
    ).textContent = replyTarget.text;

    replyPreview.hidden = false;
  }

  // Chọn tin nhắn cần trả lời.
  function setReplyTarget(message) {
    if (!message?.id) return;

    replyTarget = {
      messageId: message.id,
      senderId: message.senderId || "",
      senderName: message.senderName || "Thành viên",
      text: message.text || ""
    };

    renderReplyPreview();

    document.getElementById("chat-message-input")?.focus();
  }

  // Hủy trạng thái trả lời.
  function clearReply() {
    replyTarget = null;
    renderReplyPreview();
  }

  // Lấy dữ liệu trích dẫn để lưu cùng tin nhắn mới.
  function getReplyPayload() {
    if (!replyTarget) return null;
    return { ...replyTarget };
  }

  // Xử lý yêu cầu thu hồi tin nhắn qua Worker.
  async function handleRecall(button) {
    const message = button.closest(".chat-message-item");
    if (!message) return;

    const messageId = message.dataset.messageId;
    const user = getCurrentUser();

    if (!messageId || !user) return;

    if (recallingMessages.has(messageId)) return;

    const confirmed = window.confirm(
      "Anh có chắc muốn thu hồi tin nhắn này không?"
    );

    if (!confirmed) return;

    const type = getCurrentType();
    const roomId = getCurrentRoomId();

    if (!type || !roomId) {
      window.alert("Không xác định được phòng Chat hiện tại.");
      return;
    }

    recallingMessages.add(messageId);
    button.disabled = true;

    try {
      if (typeof onRecall !== "function") {
        throw new Error("Chưa cấu hình chức năng thu hồi.");
      }

      await onRecall({
        type,
        roomId,
        messageId
      });

      // Listener Firestore sẽ tự cập nhật nội dung đã thu hồi.
    } catch (error) {
      console.error("[Chat Recall] Lỗi thu hồi:", error);

      window.alert(
        error.message || "Không thu hồi được tin nhắn."
      );
    } finally {
      recallingMessages.delete(messageId);

      if (button.isConnected) {
        button.disabled = false;
      }
    }
  }

  // Xử lý Like / Unlike tin nhắn qua Worker.
  async function handleLike(button) {
    const message = button.closest(".chat-message-item");
    if (!message) return;

    const messageId = message.dataset.messageId;
    const user = getCurrentUser();

    if (!messageId || !user) return;

    if (likingMessages.has(messageId)) return;

    const type = getCurrentType();
    const roomId = getCurrentRoomId();

    if (!type || !roomId) {
      window.alert("Không xác định được phòng Chat hiện tại.");
      return;
    }

    if (typeof onLike !== "function") {
      window.alert("Chưa cấu hình chức năng Like.");
      return;
    }

    likingMessages.add(messageId);
    button.disabled = true;

    try {
      await onLike({
        type,
        roomId,
        messageId
      });

      // Listener Firestore sẽ tự cập nhật trạng thái Like.
    } catch (error) {
      console.error("[Chat Like] Lỗi Like:", error);

      window.alert(
        error.message || "Không thể Like tin nhắn."
      );
    } finally {
      likingMessages.delete(messageId);

      if (button.isConnected) {
        button.disabled = false;
      }
    }
  }

  // Bắt sự kiện Reply, Recall và Like trên danh sách tin nhắn.
  function bindEvents() {
    if (!messageList) {
      console.warn(
        "[Chat Interactions] Không tìm thấy danh sách tin nhắn."
      );
      return;
    }

    messageList.addEventListener("click", event => {
      // Nút Reply.
      const replyButton = event.target.closest(
        ".chat-reply-button"
      );

      if (replyButton && messageList.contains(replyButton)) {
        const message = replyButton.closest(
          ".chat-message-item"
        );

        if (!message) return;

        setReplyTarget({
          id: message.dataset.messageId,
          senderId: message.dataset.senderId,
          senderName: message.dataset.senderName,
          text: message.dataset.messageText
        });

        return;
      }

      // Nút Recall.
      const recallButton = event.target.closest(
        ".chat-recall-button"
      );

      if (recallButton && messageList.contains(recallButton)) {
        handleRecall(recallButton);
        return;
      }

      // Nút Like / Unlike.
      const likeButton = event.target.closest(
        ".chat-like-button"
      );

      if (likeButton && messageList.contains(likeButton)) {
        handleLike(likeButton);
      }
    });
  }

  createReplyPreview();
  bindEvents();

  return {
    setReplyTarget,
    clearReply,
    getReplyPayload
  };
}