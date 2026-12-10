/* =========================================================
   SMARTBOOK - CHAT PAGE
   Điều phối danh sách thành viên, phòng chat chung và chat riêng.
   Firebase:
   - Firestore users: thông tin tài khoản và chatProfile.
   - Firestore chatMessages: tin nhắn phòng chung.
   - Firestore privateChats/{chatId}/messages: tin nhắn riêng.
========================================================= */

import { auth, db, rtdb } from "../../js/firebase-config.js";
import {onAuthStateChanged} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-auth.js";
import {doc, getDoc} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-firestore.js";
import { ref, get, set} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-database.js";
import { uploadChatAvatar } from "../../js/media-api.js";
import { startChatMembers } from "./chat-members.js";
import { sendChatMessage, likeChatMessage} from "./chat-messages.js";
import {createPrivateChatManager} from "./chat-private.js";
import { createChatInteractions } from "./chat-interactions.js";
import { createChatMediaManager, recallChatMediaMessage} from "./chat-media.js";
import { watchChatPresence } from "./chat-presence.js";
import { createChatCalls } from "./chat-calls.js";


/* =========================================================
   1. TRẠNG THÁI CHAT
========================================================= */

let chatInitialized = false;

let chatAuthUnsubscribe = null;
let chatMemberUnsubscribe = null;
let chatMessageUnsubscribe = null;

let chatCurrentUser = null;
let chatCurrentProfile = null;

let chatMembers = [];

let chatCurrentType = "general";
let chatCurrentTarget = null;
let chatCurrentRoomId = null;

let chatSending = false;
let chatPrivateManager = null;

let chatInteractions = null;
let chatMediaManager = null;
let chatCalls = null;


const chatPresenceListeners = new Map();
const chatOnlineMembers = new Set();

// =========================================================
// CHAT PROFILE - HỒ SƠ CHAT RIÊNG CỦA NGƯỜI DÙNG
// Lưu nickname và metadata avatar tại RTDB chatProfiles/{uid}.
// Avatar được upload Cloudinary dạng ảnh thường, không mã hóa.
// =========================================================

let chatProfileCurrent = {
  nickname: "",
  avatarPublicId: "",
  avatarUrl: ""
};

let chatProfileSelectedFile = null;

/* =========================================================
   STICKER ĐỘNG SMARTBOOK
   - Sticker được lưu bằng mã ngắn trong trường text.
   - Không cần upload ảnh hoặc thay đổi API.
========================================================= */

const CHAT_STICKERS = [
  { id: "laugh", emoji: "😂", label: "Cười lăn", motion: "bounce" },
  { id: "love", emoji: "🥰", label: "Yêu thương", motion: "heart" },
  { id: "heart", emoji: "❤️", label: "Trái tim", motion: "heart" },
  { id: "cry", emoji: "😭", label: "Khóc nhè", motion: "shake" },
  { id: "wow", emoji: "😲", label: "Ngạc nhiên", motion: "pop" },
  { id: "thanks", emoji: "🙏", label: "Cảm ơn", motion: "float" },
  { id: "party", emoji: "🎉", label: "Chúc mừng", motion: "bounce" },
  { id: "hug", emoji: "🤗", label: "Ôm nào", motion: "heart" },
  { id: "angry", emoji: "😤", label: "Hờn dỗi", motion: "shake" },
  { id: "kiss", emoji: "😘", label: "Nụ hôn", motion: "float" },
  { id: "cool", emoji: "😎", label: "Ngầu", motion: "pop" },
  { id: "clap", emoji: "👏", label: "Hoan hô", motion: "bounce" }
];

// Tìm sticker hợp lệ từ mã được lưu trong tin nhắn.
function chatFindSticker(text) {
  const match = /^\[\[smartbook-sticker:([a-z0-9-]+)\]\]$/.exec(
    String(text || "")
  );

  if (!match) return null;

  return CHAT_STICKERS.find(item => item.id === match[1]) || null;
}

// Đóng bảng sticker.
function chatCloseStickerPicker() {
  const panel = chatElement("chat-sticker-picker");
  const toggle = chatElement("chat-sticker-toggle");

  if (panel) panel.hidden = true;

  if (toggle) {
    toggle.setAttribute("aria-expanded", "false");
  }
}

// Tạo bảng chọn sticker ngay cạnh nút sticker.
function chatSetupStickerPicker() {
  const toggle = chatElement("chat-sticker-toggle");

  if (!toggle || chatElement("chat-sticker-picker")) return;

  const host = toggle.parentElement;
  if (!host) return;

  host.classList.add("chat-sticker-host");

  const panel = document.createElement("div");
  panel.id = "chat-sticker-picker";
  panel.className = "chat-sticker-picker";
  panel.hidden = true;

  const heading = document.createElement("div");
  heading.className = "chat-sticker-picker-heading";

  const title = document.createElement("strong");
  title.textContent = "Sticker vui nhộn";

  const close = document.createElement("button");
  close.type = "button";
  close.className = "chat-sticker-close";
  close.textContent = "×";
  close.title = "Đóng";

  close.addEventListener("click", chatCloseStickerPicker);

  heading.append(title, close);

  const grid = document.createElement("div");
  grid.className = "chat-sticker-grid";

  CHAT_STICKERS.forEach(sticker => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "chat-sticker-option";
    button.dataset.stickerId = sticker.id;
    button.title = sticker.label;
    button.setAttribute("aria-label", sticker.label);

    const emoji = document.createElement("span");
    emoji.className = `chat-sticker-emoji is-${sticker.motion}`;
    emoji.textContent = sticker.emoji;

    button.appendChild(emoji);
    grid.appendChild(button);
  });

  panel.append(heading, grid);
  host.appendChild(panel);

  // Mở hoặc đóng bảng sticker.
  toggle.addEventListener("click", event => {
    event.stopPropagation();

    const willOpen = panel.hidden;
    panel.hidden = !willOpen;

    toggle.setAttribute("aria-expanded", String(willOpen));
  });

  // Chọn sticker và gửi ngay vào phòng chat.
  panel.addEventListener("click", event => {
    const button = event.target.closest("[data-sticker-id]");
    if (!button) return;

    chatSendSticker(button.dataset.stickerId);
  });

  // Bấm bên ngoài để đóng bảng sticker.
  document.addEventListener("pointerdown", event => {
    if (
      !panel.hidden &&
      !panel.contains(event.target) &&
      !toggle.contains(event.target)
    ) {
      chatCloseStickerPicker();
    }
  });
}

// Gửi sticker qua cùng luồng gửi tin nhắn hiện tại.
async function chatSendSticker(stickerId) {
  const sticker = CHAT_STICKERS.find(
    item => item.id === stickerId
  );

  if (!sticker || chatSending) return;

  const marker = `[[smartbook-sticker:${sticker.id}]]`;

  await chatSendMessageContent(marker, false);

  chatCloseStickerPicker();
}

// Hiển thị thông báo trong form hồ sơ.
function chatProfileShowStatus(message, isError = false) {
  const status = document.querySelector("#chat-profile-status");
  if (!status) return;

  status.textContent = message;
  status.classList.toggle("is-error", isError);
  status.classList.toggle("is-success", !isError && !!message);
}

// Cập nhật ảnh xem trước khi người dùng chọn avatar mới.
function chatProfilePreviewFile(file) {
  const image = document.querySelector("#chat-profile-avatar-preview");
  const placeholder = document.querySelector("#chat-profile-avatar-placeholder");

  if (!image || !placeholder) return;

  if (!file) {
    image.removeAttribute("src");
    image.hidden = true;
    placeholder.hidden = false;
    return;
  }

  const previewUrl = URL.createObjectURL(file);

  if (image.dataset.previewUrl) {
    URL.revokeObjectURL(image.dataset.previewUrl);
  }

  image.dataset.previewUrl = previewUrl;
  image.src = previewUrl;
  image.hidden = false;
  placeholder.hidden = true;
}

// Hiển thị avatar đã lưu trên giao diện Chat.
function chatProfileRenderAvatar(url) {
  const avatar = document.querySelector("#chat-current-avatar");
  if (!avatar) return;

  avatar.replaceChildren();

  if (url) {
    const image = document.createElement("img");
    image.src = url;
    image.alt = "Avatar";
    image.loading = "lazy";
    avatar.appendChild(image);
  } else {
    avatar.textContent = "♙";
  }
}

// Hiển thị nickname hiện tại trên thanh tiêu đề Chat.
function chatProfileRenderNickname(nickname) {
  const name = document.querySelector("#chat-current-name");
  if (name && nickname) {
    name.textContent = nickname;
  }
}

// Đọc hồ sơ của tài khoản đang đăng nhập.
async function chatProfileLoad() {
  const user = auth.currentUser;
  if (!user) return;

  try {
    const profileRef = ref(rtdb, `chatProfiles/${user.uid}`);
    const snapshot = await get(profileRef);
    const data = snapshot.val() || {};

    chatProfileCurrent = {
      nickname: data.nickname || "",
      avatarPublicId: data.avatarPublicId || "",
      avatarUrl: data.avatarUrl || ""
    };

    const nicknameInput = document.querySelector("#chat-profile-nickname");
    if (nicknameInput) {
      nicknameInput.value = chatProfileCurrent.nickname;
    }

    const image = document.querySelector("#chat-profile-avatar-preview");
    const placeholder = document.querySelector("#chat-profile-avatar-placeholder");

    if (image && chatProfileCurrent.avatarUrl) {
      image.src = chatProfileCurrent.avatarUrl;
      image.hidden = false;
      if (placeholder) placeholder.hidden = true;
    } else if (image) {
      image.removeAttribute("src");
      image.hidden = true;
      if (placeholder) placeholder.hidden = false;
    }

       chatProfileRenderMyAccount();

    console.log("[Chat Profile] Đã tải hồ sơ:", {
      nickname: chatProfileCurrent.nickname,
      hasAvatar: !!chatProfileCurrent.avatarUrl
    });

  } catch (error) {
    console.error("[Chat Profile] Lỗi tải hồ sơ:", error);
    chatProfileShowStatus("Không thể tải hồ sơ Chat.", true);
  }
}

// Mở form hồ sơ.
async function chatProfileOpen() {
  const modal = document.querySelector("#chat-profile-modal");
  if (!modal) return;

  chatProfileSelectedFile = null;
  chatProfileShowStatus("");

  const input = document.querySelector("#chat-profile-avatar-input");
  if (input) input.value = "";

  await chatProfileLoad();

  modal.hidden = false;
  document.body.style.overflow = "hidden";
}

// Đóng form hồ sơ.
function chatProfileClose() {
  const modal = document.querySelector("#chat-profile-modal");
  if (!modal) return;

  modal.hidden = true;
  document.body.style.overflow = "";

  const image = document.querySelector("#chat-profile-avatar-preview");
  if (image?.dataset.previewUrl) {
    URL.revokeObjectURL(image.dataset.previewUrl);
    delete image.dataset.previewUrl;
  }

  chatProfileSelectedFile = null;
}

// Lưu nickname và avatar vào RTDB.
async function chatProfileSave(event) {
  event.preventDefault();

  const user = auth.currentUser;
  if (!user) {
    chatProfileShowStatus("Phiên đăng nhập không hợp lệ. Vui lòng đăng nhập lại.", true);
    return;
  }

  const nicknameInput = document.querySelector("#chat-profile-nickname");
  const saveButton = document.querySelector("#chat-profile-save");

  const nickname = nicknameInput?.value.trim() || "";

  if (nickname.length < 1 || nickname.length > 40) {
    chatProfileShowStatus("Nickname phải có từ 1 đến 40 ký tự.", true);
    nicknameInput?.focus();
    return;
  }

  if (saveButton) saveButton.disabled = true;
  chatProfileShowStatus("Đang lưu hồ sơ...");

  try {
    let avatarPublicId = chatProfileCurrent.avatarPublicId;
    let avatarUrl = chatProfileCurrent.avatarUrl;

    // Chỉ upload khi người dùng đã chọn ảnh mới.
    if (chatProfileSelectedFile) {
      chatProfileShowStatus("Đang tải avatar lên Cloudinary...");

      const uploadResult = await uploadChatAvatar(chatProfileSelectedFile);

      if (!uploadResult?.success || !uploadResult?.verified) {
        throw new Error("CHAT_AVATAR_UPLOAD_NOT_VERIFIED");
      }

      avatarPublicId = uploadResult.publicId;
      avatarUrl = uploadResult.secureUrl;
    }

    // Kiểm tra lại phiên đăng nhập trước khi ghi dữ liệu.
    if (auth.currentUser?.uid !== user.uid) {
      throw new Error("CHAT_PROFILE_AUTH_CHANGED");
    }

    const profileData = {
      nickname,
      avatarPublicId,
      avatarUrl,
      updatedAt: Date.now()
    };

    await set(
      ref(rtdb, `chatProfiles/${user.uid}`),
      profileData
    );

    chatProfileCurrent = {
      nickname,
      avatarPublicId,
      avatarUrl
    };

    chatProfileSelectedFile = null;

    // Cập nhật ngay phần tiêu đề hội thoại.
    chatProfileRenderNickname(nickname);
    chatProfileRenderAvatar(avatarUrl);
    chatProfileRenderMyAccount();
    chatProfileShowStatus("Đã lưu hồ sơ Chat thành công.");

    console.log("[Chat Profile] Đã lưu:", {
      uid: user.uid,
      nickname,
      avatarPublicId,
      hasAvatar: !!avatarUrl
    });

    setTimeout(() => {
      chatProfileClose();
    }, 700);

  } catch (error) {
    console.error("[Chat Profile] Lỗi lưu hồ sơ:", error);

    const message = error?.message || "";

    if (message.includes("PERMISSION_DENIED")) {
      chatProfileShowStatus(
        "RTDB chưa cấp quyền lưu hồ sơ. Cần kiểm tra Database Rules.",
        true
      );
    } else if (message === "CHAT_AVATAR_UPLOAD_NOT_VERIFIED") {
      chatProfileShowStatus("Avatar chưa được xác minh trên Cloudinary.", true);
    } else {
      chatProfileShowStatus("Không thể lưu hồ sơ. Kiểm tra Console để xem lỗi.", true);
    }

  } finally {
    if (saveButton) saveButton.disabled = false;
  }
}

// =========================================================
// HIỂN THỊ AVATAR VÀ NICKNAME CỦA TÀI KHOẢN ĐANG ĐĂNG NHẬP
// =========================================================
function chatProfileRenderMyAccount() {
  const user = auth.currentUser;
  if (!user) return;

  // Ưu tiên nickname đã thiết lập trong hồ sơ Chat
  const nickname =
    chatProfileCurrent.nickname ||
    user.displayName ||
    user.email?.split("@")[0] ||
    "Tài khoản";

  const avatarUrl = chatProfileCurrent.avatarUrl || "";

  // Cập nhật tên tài khoản nếu có khu vực hiển thị
  const nameElement = document.querySelector("#chat-my-name");
  if (nameElement) {
    nameElement.textContent = nickname;
  }

  // Cập nhật avatar ở khu vực tài khoản nếu có
  const avatarElement = document.querySelector("#chat-my-avatar");

  if (avatarElement) {
    avatarElement.replaceChildren();

    if (avatarUrl) {
      const image = document.createElement("img");
      image.src = avatarUrl;
      image.alt = "Avatar của tôi";
      image.loading = "lazy";
      avatarElement.appendChild(image);
    } else {
      avatarElement.textContent = "♙";
    }
  }

  // Cập nhật avatar trên nút mở hồ sơ
  const buttonAvatar = document.querySelector(
    "#chat-open-profile-avatar"
  );

  const buttonPlaceholder = document.querySelector(
    "#chat-open-profile-placeholder"
  );

  if (buttonAvatar) {
    if (avatarUrl) {
      buttonAvatar.src = avatarUrl;
      buttonAvatar.hidden = false;

      if (buttonPlaceholder) {
        buttonPlaceholder.hidden = true;
      }
    } else {
      buttonAvatar.removeAttribute("src");
      buttonAvatar.hidden = true;

      if (buttonPlaceholder) {
        buttonPlaceholder.hidden = false;
      }
    }
  }
}


// Gắn các sự kiện của form hồ sơ.
function chatProfileBindEvents() {
  const openButton = document.querySelector("#chat-open-profile");
  const closeButton = document.querySelector("#chat-profile-close");
  const cancelButton = document.querySelector("#chat-profile-cancel");
  const form = document.querySelector("#chat-profile-form");
  const avatarInput = document.querySelector("#chat-profile-avatar-input");
  const modal = document.querySelector("#chat-profile-modal");

  openButton?.addEventListener("click", chatProfileOpen);
  closeButton?.addEventListener("click", chatProfileClose);
  cancelButton?.addEventListener("click", chatProfileClose);

  form?.addEventListener("submit", chatProfileSave);

  avatarInput?.addEventListener("change", () => {
    const file = avatarInput.files?.[0] || null;
    if (!file) return;

    const allowedTypes = ["image/jpeg", "image/png", "image/webp"];

    if (!allowedTypes.includes(file.type)) {
      avatarInput.value = "";
      chatProfileSelectedFile = null;
      chatProfileShowStatus("Chỉ chấp nhận ảnh JPG, PNG hoặc WebP.", true);
      return;
    }

    if (file.size > 5 * 1024 * 1024) {
      avatarInput.value = "";
      chatProfileSelectedFile = null;
      chatProfileShowStatus("Ảnh đại diện không được vượt quá 5 MB.", true);
      return;
    }

    chatProfileSelectedFile = file;
    chatProfilePreviewFile(file);
    chatProfileShowStatus("Đã chọn ảnh đại diện mới.");
  });

  modal?.addEventListener("click", event => {
    if (event.target === modal) chatProfileClose();
  });

  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && modal && !modal.hidden) {
      chatProfileClose();
    }
  });
}

/* =========================================================
   2. HÀM TRUY CẬP DOM
========================================================= */

// Lấy phần tử theo ID.
function chatElement(id) {
  return document.getElementById(id);
}


// Hiển thị thông báo trong khu vực trạng thái Chat.
function chatSetStatus(message, isError = false) {
  const element = chatElement("chat-typing-indicator");

  if (!element) return;

  element.textContent = message || "";
  element.classList.toggle("is-error", isError);
  element.hidden = !message;
}


// Hiển thị số lượng thành viên.
function chatSetMemberCount(count) {
  const element = chatElement("chat-member-count");

  if (element) {
    element.textContent = String(count);
  }
}


// Chuyển Timestamp Firestore thành giờ hiển thị.
function chatFormatTime(value) {
  if (!value) return "";

  let date = null;

  if (typeof value.toDate === "function") {
    date = value.toDate();
  } else {
    date = new Date(value);
  }

  if (Number.isNaN(date.getTime())) return "";

  return date.toLocaleTimeString("vi-VN", {
    hour: "2-digit",
    minute: "2-digit"
  });
}


// Tạo avatar dự phòng khi thành viên chưa có ảnh.
function chatCreateAvatar(name, avatarUrl, className = "") {
  const container = document.createElement("div");

  container.className = `chat-avatar ${className}`.trim();

  if (avatarUrl) {
    const image = document.createElement("img");

    image.src = avatarUrl;
    image.alt = name || "Avatar";
    image.loading = "lazy";

    image.onerror = () => {
      container.replaceChildren();

      const fallback = document.createElement("span");
      fallback.textContent = chatGetInitial(name);

      container.appendChild(fallback);
    };

    container.appendChild(image);
  } else {
    const fallback = document.createElement("span");

    fallback.textContent = chatGetInitial(name);

    container.appendChild(fallback);
  }

  return container;
}


// Lấy chữ cái đầu của họ tên.
function chatGetInitial(name) {
  const value = String(name || "").trim();

  return value
    ? value.charAt(0).toLocaleUpperCase("vi-VN")
    : "S";
}


/* =========================================================
   3. KIỂM TRA QUYỀN CHAT
========================================================= */

// Kiểm tra tài khoản đã được duyệt và được cấp quyền Chat.
function chatHasPermission(account) {
  if (!account) return false;

  const role = account.role || account.account?.role || "";
  const status = account.status || account.account?.status || "";

  // Tài khoản Admin được phép sử dụng Chat.
  if (role === "admin") return true;

  // Thành viên phải được duyệt và có quyền Chat.
  return (
    status === "approved" &&
    account.permissions?.chat === true
  );
}


// Tải thông tin tài khoản hiện tại.
// Tải hồ sơ người dùng hiện tại và xác định tên hiển thị trong Chat.
// Tải hồ sơ tài khoản và nickname từ Realtime Database.
async function chatLoadCurrentProfile(user) {
  // Đọc thông tin tài khoản từ Firestore.
  const accountRef = doc(db, "users", user.uid);
  const accountSnap = await getDoc(accountRef);

  if (!accountSnap.exists()) {
    throw new Error("ACCOUNT_NOT_FOUND");
  }

  const account = accountSnap.data();

  if (!chatHasPermission(account)) {
    throw new Error("CHAT_ACCESS_DENIED");
  }

  // Đọc nickname và avatar từ Realtime Database.
  let chatProfile = {};

  try {
    const profileRef = ref(rtdb, `chatProfiles/${user.uid}`);
    const profileSnap = await get(profileRef);

    if (profileSnap.exists()) {
      chatProfile = profileSnap.val() || {};
    }
  } catch (error) {
    console.error(
      "[Smartbook Chat] Không đọc được chatProfiles:",
      error
    );
  }

  // Ưu tiên nickname trong Realtime Database.
  const displayName =
    chatProfile.nickname ||
    chatProfile.displayName ||
    account.chatProfile?.displayName ||
    account.displayName ||
    account.fullName ||
    account.name ||
    user.displayName ||
    user.email?.split("@")[0] ||
    "Thành viên";

  chatCurrentProfile = {
    uid: user.uid,
    displayName: displayName,
    avatarUrl:
      chatProfile.avatarUrl ||
      account.chatProfile?.avatarUrl ||
      user.photoURL ||
      ""
  };

  console.log(
    "[Smartbook Chat] Hồ sơ người gửi:",
    chatCurrentProfile
  );

  return account;
}


/* =========================================================
   4. TẢI DANH SÁCH THÀNH VIÊN
========================================================= */

// Đọc danh sách tài khoản đã được duyệt từ Firestore,
// sau đó ghép nickname và avatar từ RTDB chatProfiles.


// =========================================================
// CHAT - ĐÁNH DẤU PHÒNG ĐÃ ĐỌC QUA CHAT WORKER
// =========================================================
async function chatMarkRoomRead(type, roomId) {
  const user = chatCurrentUser;

  if (!user || !type || !roomId) return;

  try {
    const idToken = await user.getIdToken();

    const response = await fetch(
      "https://smartbook-chat-api.truongthanh10101971.workers.dev/read-state/mark",
      {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${idToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          type,
          roomId
        })
      }
    );

    const result = await response.json();

    if (!response.ok || !result.success) {
      throw new Error(
        result.message || "Không thể đánh dấu phòng đã đọc."
      );
    }

    console.log("[Chat Read State] Đã đánh dấu:", {
      type,
      roomId
    });

    // Báo cho bộ đếm toàn ứng dụng cập nhật mốc đã đọc.
    window.dispatchEvent(
      new CustomEvent("smartbook:chat-room-read", {
        detail: {
          type,
          roomId,
          lastReadAt: result.lastReadAt
        }
      })
    );

  } catch (error) {
    console.warn(
      "[Chat Read State] Không thể cập nhật trạng thái:",
      error
    );
  }
}

/* =========================================================
   KHỞI ĐỘNG ĐỒNG BỘ DANH SÁCH THÀNH VIÊN
   Logic tải dữ liệu nằm trong chat-members.js.
   chat.js chỉ tiếp nhận dữ liệu và cập nhật giao diện.
========================================================= */

function chatLoadMembers() {
  const container = chatElement("chat-member-list");

  if (!container || !chatCurrentUser) return;

  // Dừng listener cũ trước khi khởi động listener mới.
  if (chatMemberUnsubscribe) {
    chatMemberUnsubscribe();
    chatMemberUnsubscribe = null;
  }

  container.replaceChildren();

  const loading = document.createElement("div");
  loading.className = "chat-member-loading";
  loading.textContent = "Đang đồng bộ thành viên...";
  container.appendChild(loading);

  const loadingUid = chatCurrentUser.uid;

  chatMemberUnsubscribe = startChatMembers({
    db,
    rtdb,
    currentUser: chatCurrentUser,

    // Nhận danh sách thành viên sau mỗi lần Firestore thay đổi.
    onUpdate: members => {
      if (
        !chatCurrentUser ||
        chatCurrentUser.uid !== loadingUid
      ) {
        return;
      }

	chatMembers = members;
	chatSyncPresenceListeners();
	chatRenderMembers();
	chatSetMemberCount(members.length);
    },

    // Xử lý lỗi đồng bộ.
    onError: error => {
      console.error(
        "[Smartbook Chat] Không thể đồng bộ thành viên:",
        error
      );

      container.replaceChildren();

      const message = document.createElement("p");
      message.className = "chat-empty-message";
      message.textContent =
        "Không thể đồng bộ danh sách thành viên. Vui lòng kiểm tra kết nối.";

      container.appendChild(message);
    }
  });
}


// Đồng bộ listener trạng thái Online của các thành viên.
function chatSyncPresenceListeners() {
  if (!chatCurrentUser) return;

  const memberUids = new Set(
    chatMembers
      .map(member => member.uid)
      .filter(uid => uid && uid !== chatCurrentUser.uid)
  );

  // Hủy listener của thành viên không còn trong danh sách.
  for (const [uid, unsubscribe] of chatPresenceListeners) {
    if (!memberUids.has(uid)) {
      unsubscribe();
      chatPresenceListeners.delete(uid);
      chatOnlineMembers.delete(uid);
    }
  }

  // Chỉ đăng ký listener mới, không đăng ký trùng.
  for (const uid of memberUids) {
    if (chatPresenceListeners.has(uid)) continue;

    const unsubscribe = watchChatPresence({
      rtdb,
      uid,

      onChange: isOnline => {
        if (!chatCurrentUser) return;

        if (isOnline) {
          chatOnlineMembers.add(uid);
        } else {
          chatOnlineMembers.delete(uid);
        }

        chatUpdateMemberPresence(uid, isOnline);
      },

      onError: error => {
        console.warn(
          "[Chat Presence] Không thể đọc trạng thái:",
          uid,
          error
        );
      }
    });

    chatPresenceListeners.set(uid, unsubscribe);
  }
}


// Cập nhật chấm Online mà không vẽ lại toàn bộ danh sách.
function chatUpdateMemberPresence(uid, isOnline) {
  const container = chatElement("chat-member-list");
  if (!container) return;

  const buttons = container.querySelectorAll(
    ".chat-member-item"
  );

  buttons.forEach(button => {
    if (button.dataset.uid !== uid) return;

    const dot = button.querySelector(".chat-presence-dot");
    if (!dot) return;

    dot.classList.toggle("is-online", isOnline);
    dot.title = isOnline ? "Đang Online" : "Offline";
    dot.setAttribute(
      "aria-label",
      isOnline ? "Đang Online" : "Offline"
    );
  });
}

// Vẽ danh sách thành viên lên giao diện.
function chatRenderMembers() {
  const container = chatElement("chat-member-list");

 if (!container || !chatCurrentUser) return;

container.replaceChildren();

  chatSetMemberCount(chatMembers.length);

  if (chatMembers.length === 0) {
    const empty = document.createElement("p");

    empty.className = "chat-empty-message";
    empty.textContent = "Chưa có thành viên Chat khác.";

    container.appendChild(empty);

    return;
  }

  chatMembers.forEach(member => {
    const button = document.createElement("button");

    button.type = "button";
    button.className = "chat-member-item";

    button.dataset.uid = member.uid;

    const avatar = chatCreateAvatar(
  member.displayName,
  member.avatarUrl
);

// Chấm trạng thái Online / Offline.
const presenceDot = document.createElement("span");

presenceDot.className = "chat-presence-dot";

const isOnline = chatOnlineMembers.has(member.uid);

presenceDot.classList.toggle("is-online", isOnline);
presenceDot.title = isOnline ? "Đang Online" : "Offline";
presenceDot.setAttribute(
  "aria-label",
  isOnline ? "Đang Online" : "Offline"
);

avatar.appendChild(presenceDot);

    const name = document.createElement("span");

    name.className = "chat-member-name";
    name.textContent = member.displayName;

    button.append(avatar, name);

    button.addEventListener("click", () => {
      chatOpenPrivate(member.uid);
    });

    container.appendChild(button);
  });

  chatApplyMemberSearch();
}


// Lọc danh sách theo từ khóa tìm kiếm.
function chatApplyMemberSearch() {
  const input = chatElement("chat-member-search");

  const keyword = input?.value
    ?.trim()
    .toLocaleLowerCase("vi-VN") || "";

  document
    .querySelectorAll("#chat-member-list .chat-member-item")
    .forEach(button => {
      const member = chatMembers.find(
        item => item.uid === button.dataset.uid
      );

      const name = member?.displayName
        ?.toLocaleLowerCase("vi-VN") || "";

      button.hidden = !name.includes(keyword);
    });
}


/* =========================================================
   5. ĐIỀU KHIỂN PHẦN TIÊU ĐỀ CUỘC TRÒ CHUYỆN
========================================================= */

// Cập nhật tên và avatar của phòng hiện tại.
function chatUpdateHeader(name, avatarUrl = "") {
  const nameElement = chatElement("chat-current-name");
  const avatarElement = chatElement("chat-current-avatar");
  const statusElement = chatElement("chat-current-status");

  if (nameElement) {
    nameElement.textContent = name;
  }

  if (avatarElement) {
    avatarElement.replaceChildren();

    const avatar = chatCreateAvatar(
      name,
      avatarUrl,
      "chat-current-avatar-image"
    );

    avatarElement.appendChild(avatar);
  }

  if (statusElement) {
    statusElement.textContent =
      chatCurrentType === "general"
        ? "Phòng trò chuyện chung"
        : "Trò chuyện riêng";
  }
}


// Đánh dấu phòng đang được chọn.
function chatUpdateActiveMember() {
  document
    .querySelectorAll("#chat-member-list .chat-member-item")
    .forEach(button => {
      button.classList.toggle(
        "is-active",
        chatCurrentType === "private" &&
        button.dataset.uid === chatCurrentTarget?.uid
      );
    });

  chatElement("chat-general-room")
    ?.classList.toggle(
      "is-active",
      chatCurrentType === "general"
    );
}


/* =========================================================
   6. QUẢN LÝ LISTENER TIN NHẮN
========================================================= */

// Dừng listener tin nhắn hiện tại trước khi mở phòng khác.
function chatStopMessageListener() {
  if (chatMessageUnsubscribe) {
    chatMessageUnsubscribe();
  }

  chatMessageUnsubscribe = null;
}


// Hiển thị trạng thái phòng chat trống.
function chatRenderEmptyMessage(message) {
 chatMediaManager?.clearRenderedMedia();
  const container = chatElement("chat-message-list");

  if (!container) return;

  container.replaceChildren();

  const empty = document.createElement("div");

  empty.className = "chat-empty-message";
  empty.textContent = message;

  container.appendChild(empty);
}


// Cuộn đến tin nhắn cuối cùng.
function chatScrollToBottom() {
  const container = chatElement("chat-message-area");

  if (!container) return;

  container.scrollTop = container.scrollHeight;
}


/* =========================================================
   7. HIỂN THỊ TIN NHẮN
========================================================= */

// Vẽ danh sách tin nhắn an toàn bằng textContent.

/**
 * Hiển thị danh sách tin nhắn trong phòng Chat.
 * - Tin nhắn của tài khoản hiện tại nằm bên phải.
 * - Tin nhắn của người khác nằm bên trái.
 * - Mỗi tin nhắn có avatar, nickname, nội dung và thời gian.
 */
function chatRenderMessages(snapshot) {
  const container = chatElement("chat-message-list");

  if (!container || !chatCurrentUser) return;

  // Bắt đầu một lượt render mới, quản lý các media đang tải.
  const mediaRenderToken = chatMediaManager?.beginRender();

console.log("[Chat Media Debug]", {
  type: chatCurrentType,
  roomId: chatCurrentRoomId,
  documents: snapshot.size,
  mediaMessages: snapshot.docs.filter(doc => {
    const data = doc.data();
    return !data.recalled &&
      Array.isArray(data.media) &&
      data.media.length > 0;
  }).length,
  renderToken: mediaRenderToken,
  mediaManagerReady: !!chatMediaManager
});

  container.replaceChildren();

  if (snapshot.empty) {
    chatRenderEmptyMessage(
      "Chưa có tin nhắn. Hãy gửi lời chào đầu tiên!"
    );
    return;
  }

  snapshot.docs.forEach(item => {
    const data = item.data({
      serverTimestamps: "estimate"
    });

  // Nhận diện sticker hợp lệ trong tin nhắn.
  // Biến sticker được khai báo riêng cho từng tin nhắn.
  const sticker = data.recalled
    ? null
    : chatFindSticker(data.text);

    // Xác định tin nhắn của mình hay của người khác.
    const isOwnMessage =
      data.senderId === chatCurrentUser.uid;

    // Khung tin nhắn.
    const message = document.createElement("article");

    message.className = isOwnMessage
      ? "chat-message-item is-own"
      : "chat-message-item";

    message.dataset.messageId = item.id;
// Lưu dữ liệu cần thiết cho chức năng Reply.
const senderName =
  data.senderName ||
  data.displayName ||
  "Thành viên";

message.dataset.senderId = data.senderId || "";
message.dataset.senderName = senderName;
// Khi trả lời sticker, hiển thị tên sticker thay vì mã kỹ thuật.
message.dataset.messageText = sticker
  ? `[Sticker] ${sticker.label}`
  : (data.text || "");

    // Avatar người gửi.
    const avatar = document.createElement("div");
    avatar.className = "chat-message-avatar";

const avatarUrl = data.avatarUrl || data.avatar || "";

    if (avatarUrl) {
      const image = document.createElement("img");

      image.src = avatarUrl;
      image.alt = senderName;
      image.loading = "lazy";

      image.onerror = () => {
        avatar.textContent = senderName.trim().charAt(0).toUpperCase();
      };

      avatar.appendChild(image);
    } else {
      avatar.textContent =
        (data.senderName || "T").trim().charAt(0).toUpperCase();
    }

    // Nội dung tin nhắn.
    const content = document.createElement("div");
    content.className = "chat-message-content";

    // Tên người gửi.
const sender = document.createElement("div");
sender.className = "chat-message-sender";
sender.textContent = senderName;

// Hàng tiêu đề: avatar đi cùng nickname.
const header = document.createElement("div");
header.className = "chat-message-header";
header.append(avatar, sender);
content.appendChild(header);

    // Hiển thị nội dung tin nhắn được trả lời.
if (data.replyTo) {
  const replyQuote = document.createElement("div");
  replyQuote.className = "chat-message-reply-quote";
  const replyName = document.createElement("div");
  replyName.className = "chat-message-reply-name";
  replyName.textContent =
    data.replyTo.senderName || "Thành viên";
  const replyText = document.createElement("div");
  replyText.className = "chat-message-reply-text";
  replyText.textContent = data.replyTo.text || "";
  replyQuote.append(replyName, replyText);
  content.appendChild(replyQuote);
}

// Chỉ tạo bong bóng khi có nội dung văn bản,
// sticker hoặc thông báo thu hồi.
const messageText = String(data.text || "").trim();

if (sticker) {
  const bubble = document.createElement("div");
  bubble.className = "chat-message-sticker-bubble";

  const emoji = document.createElement("span");

  emoji.className =
    `chat-message-sticker-emoji is-${sticker.motion}`;

  emoji.textContent = sticker.emoji;
  emoji.setAttribute("role", "img");
  emoji.setAttribute("aria-label", sticker.label);

  bubble.appendChild(emoji);
  content.appendChild(bubble);

} else if (data.recalled || messageText) {
  const bubble = document.createElement("div");

  bubble.className = data.recalled
    ? "chat-message-bubble is-recalled"
    : "chat-message-bubble";

  bubble.textContent = data.recalled
    ? "Tin nhắn đã được thu hồi"
    : messageText;

  content.appendChild(bubble);
}
// Hiển thị ảnh, video hoặc tệp đính kèm.
// Tin nhắn đã thu hồi tuyệt đối không hiển thị media.
if (
  !data.recalled &&
  Array.isArray(data.media) &&
  data.media.length > 0
) {
  const mediaHost = document.createElement("div");

  mediaHost.className = "chat-message-media-host";

  content.appendChild(mediaHost);

  chatMediaManager?.renderMessageMedia(
    data.media,
    mediaHost,
    mediaRenderToken
  );
}
// Nút Like / Unlike - đặt bên trái dưới nội dung.
if (!data.recalled) {
  const likedBy = Array.isArray(data.likedBy)
    ? data.likedBy
    : [];

  const hasLikes = likedBy.length > 0;

  const isLikedByMe = likedBy.includes(
    chatCurrentUser.uid
  );

  const likeButton = document.createElement("button");
  likeButton.type = "button";
  likeButton.className = "chat-like-button";

  likeButton.classList.toggle("is-liked", hasLikes);

  likeButton.textContent = hasLikes
    ? `❤️ ${likedBy.length}`
    : `♡ ${likedBy.length}`;

  likeButton.title = isLikedByMe
    ? "Bỏ Like"
    : "Thích tin nhắn";

  content.appendChild(likeButton);
}

// Hàng thao tác: Reply, Thu hồi và thời gian.
const actionRow = document.createElement("div");
actionRow.className = "chat-message-actions";


// Thời gian gửi.
const time = document.createElement("time");
time.className = "chat-message-time";
time.textContent = chatFormatTime(data.createdAt);
actionRow.appendChild(time);

// Nút Reply.
const replyButton = document.createElement("button");
replyButton.type = "button";
replyButton.className = "chat-reply-button";
replyButton.textContent = "↩ Reply";
replyButton.title = "Trả lời tin nhắn";

actionRow.appendChild(replyButton);

// Nút Thu hồi: chỉ hiện với tin nhắn của mình.
if (isOwnMessage && !data.recalled) {
  const recallButton = document.createElement("button");
  recallButton.type = "button";
  recallButton.className = "chat-recall-button";
  recallButton.textContent = "Thu hồi";
  recallButton.title = "Thu hồi tin nhắn";

  actionRow.appendChild(recallButton);
}



// Đưa hàng thao tác vào nội dung.
content.appendChild(actionRow);


    
    // Avatar đã nằm cùng nickname trong chat-message-header.
    message.appendChild(content);
    container.appendChild(message);
  });

  chatScrollToBottom();
}


// Mở phòng Chat chung.
function chatOpenGeneral() {
  if (!chatPrivateManager) {
    console.error(
      "[Smartbook Chat] Private Manager chưa được khởi tạo."
    );
    return;
  }

  chatPrivateManager.openGeneral();
  chatCalls?.setContext({ type: "general", targetUid: null });
}

// Tạo ID phòng riêng ổn định.
function chatCreatePrivateId(uidA, uidB) {
  return chatPrivateManager.createPrivateId(uidA, uidB);
}

// Mở Chat riêng với thành viên được chọn.
function chatOpenPrivate(targetUid) {
  if (!chatPrivateManager) {
    console.error(
      "[Smartbook Chat] Private Manager chưa được khởi tạo."
    );
    return;
  }

  chatPrivateManager.openPrivate(targetUid);
  chatCalls?.setContext({ type: "private", targetUid });
}

// Hiện hoặc ẩn nút quay lại Chat chung.
function chatSetBackButton(visible) {
    const button = document.querySelector("#chat-back-general");
  if (button) {
    button.hidden = !visible;
  }
}

/* =========================================================
   10. GỬI TIN NHẮN VĂN BẢN
========================================================= */

// Gửi tin nhắn vào phòng chung hoặc phòng riêng.
/* =========================================================
   GỬI TIN NHẮN VĂN BẢN
   Xử lý gửi được chuyển sang chat-messages.js.
========================================================= */

// Gửi nội dung văn bản hoặc sticker vào phòng chat.
async function chatSendMessageContent(messageText, clearInput = true) {
  const input = chatElement("chat-message-input");
  const button = chatElement("chat-send-message");

  if (!messageText || chatSending) return;

  if (!chatCurrentUser || !chatCurrentProfile) {
    chatSetStatus("Vui lòng đăng nhập để gửi tin nhắn.", true);
    return;
  }

  chatSending = true;

  if (button) button.disabled = true;

  try {
    const sender = {
      uid: chatCurrentUser.uid,
      displayName: chatCurrentProfile.displayName,
      avatarUrl: chatCurrentProfile.avatarUrl
    };

    await sendChatMessage({
      db,
      type: chatCurrentType,
      roomId: chatCurrentRoomId,
      sender,
      text: messageText,
      replyTo: chatInteractions?.getReplyPayload() || null
    });

    chatInteractions?.clearReply();

    if (clearInput && input) {
      input.value = "";
      input.focus();
    }

    chatSetStatus("");

  } catch (error) {
    console.error("[Smartbook Chat] Lỗi gửi tin nhắn:", error);

    chatSetStatus(
      "Không gửi được tin nhắn. Vui lòng thử lại.",
      true
    );

  } finally {
    chatSending = false;

    if (button) button.disabled = false;
  }
}

// Gửi tin nhắn văn bản từ ô nhập.
async function chatSendMessage() {
  const input = chatElement("chat-message-input");
  const text = input?.value?.trim() || "";

  if (!text) return;

  await chatSendMessageContent(text, true);
}

/* =========================================================
   ĐIỀU KHIỂN DANH SÁCH THÀNH VIÊN TRÊN MOBILE
   - Mặc định thu gọn.
   - Bấm ∆ để mở danh sách.
   - Chọn thành viên hoặc quay về Chat chung thì tự thu gọn.
========================================================= */

// Trạng thái đóng/mở danh sách thành viên.
function chatSetMemberListExpanded(expanded) {
  const sidebar = document.querySelector(".chat-sidebar");
  const button = document.querySelector("#chat-toggle-members");

  if (!sidebar) return;

  sidebar.classList.toggle(
    "is-member-list-expanded",
    expanded
  );

  sidebar.classList.toggle(
    "is-member-list-collapsed",
    !expanded
  );

  if (button) {
    button.setAttribute("aria-expanded", String(expanded));
    button.textContent = "∆";
    button.title = expanded
      ? "Ẩn danh sách thành viên"
      : "Hiện danh sách thành viên";
  }
}

// Tạo nút ∆ tự động trong tiêu đề danh sách thành viên.
// Điều khiển nút ∆ mở/ẩn danh sách thành viên trên mobile.
function chatSetupMemberToggle() {
  const button = chatElement("chat-toggle-members");

  if (!button) return;

  // Mặc định thu gọn danh sách.
  chatSetMemberListExpanded(false);

  // Gắn sự kiện mở/đóng danh sách.
  button.onclick = () => {
    const sidebar = document.querySelector(".chat-sidebar");

    const isExpanded = sidebar?.classList.contains(
      "is-member-list-expanded"
    );

    chatSetMemberListExpanded(!isExpanded);
  };
}


/* =========================================================
   11. GẮN SỰ KIỆN GIAO DIỆN
========================================================= */

// Gắn các sự kiện tìm kiếm, làm mới, chọn phòng và gửi tin nhắn.
function chatBindEvents() {
 chatSetupStickerPicker();
 chatSetupMemberToggle();
 chatMediaManager?.bindEvents();
  chatElement("chat-member-search")
    ?.addEventListener("input", chatApplyMemberSearch);

  chatElement("chat-general-room")
    ?.addEventListener("click", chatOpenGeneral);

  chatElement("chat-send-message")
    ?.addEventListener("click", chatSendMessage);

const backButton = document.querySelector("#chat-back-general");
if (backButton) {
  backButton.addEventListener("click", chatOpenGeneral);
}

  chatElement("chat-message-input")
    ?.addEventListener("keydown", event => {
      if (
        event.key === "Enter" &&
        !event.shiftKey &&
        !event.isComposing
      ) {
        event.preventDefault();
        chatSendMessage();
      }
    });
}


/* =========================================================
   12. KHỞI TẠO CHAT SAU KHI XÁC THỰC
========================================================= */

// Khởi chạy dữ liệu Chat cho tài khoản hiện tại.
async function chatStart(user) {
  chatCurrentUser = user;

  try {
    const account = await chatLoadCurrentProfile(user);

    // Không tiếp tục nếu tài khoản đã đổi trong lúc tải dữ liệu.
    if (auth.currentUser?.uid !== user.uid) return;

    if (!chatHasPermission(account)) {
  throw new Error("CHAT_ACCESS_DENIED");
}


await chatLoadMembers();

    if (auth.currentUser?.uid !== user.uid) return;

    // Bắt đầu theo dõi lời mời gọi đến sau khi tài khoản đã có quyền Chat.
    chatCalls?.start();

    // Mặc định luôn mở Chat chung.
    chatOpenGeneral();

    console.log(
      "[Smartbook Chat] Đã khởi tạo:",
      user.uid
    );

  } catch (error) {
    console.error(
      "[Smartbook Chat] Không thể khởi tạo:",
      error
    );

    chatStopMessageListener();

    chatRenderEmptyMessage(
      error.message === "CHAT_ACCESS_DENIED"
        ? "Tài khoản chưa được cấp quyền sử dụng Chat."
        : "Không thể khởi tạo Chat. Vui lòng kiểm tra tài khoản và kết nối."
    );
  }
}


/* =========================================================
   13. DỌN DẸP DỮ LIỆU PHIÊN CHAT
========================================================= */

// Chỉ dọn dữ liệu phiên, không hủy listener xác thực.
function chatResetSession() {
  chatCalls?.stop();
  chatStopMessageListener();
chatMediaManager?.clearRenderedMedia();

// Hủy toàn bộ listener trạng thái thành viên.
for (const unsubscribe of chatPresenceListeners.values()) {
  unsubscribe();
}

chatPresenceListeners.clear();
chatOnlineMembers.clear();

  if (chatMemberUnsubscribe) {
    chatMemberUnsubscribe();
  }

  chatMemberUnsubscribe = null;

  chatCurrentUser = null;
  chatCurrentProfile = null;

  chatMembers = [];

  chatCurrentType = "general";
  chatCurrentTarget = null;
  chatCurrentRoomId = null;
  chatSetBackButton(false);
  chatSending = false;
}


// Hủy toàn bộ listener khi rời trang.
function chatCleanup() {
  if (chatAuthUnsubscribe) {
    chatAuthUnsubscribe();
  }

  chatAuthUnsubscribe = null;

  chatResetSession();
}


/* =========================================================
   14. HÀM KHỞI TẠO TRANG
   ========================================================= */

// Khởi tạo Chat sau khi chat.html được tải.
export function initPage() {
  if (chatInitialized) return;

  chatInitialized = true;

  // Khởi tạo bộ quản lý phòng Chat.
  chatPrivateManager = createPrivateChatManager({
    db,
    markRoomRead: chatMarkRoomRead,
    getCurrentUser: () => chatCurrentUser,
    getMembers: () => chatMembers,
    getCurrentType: () => chatCurrentType,
    getCurrentRoomId: () => chatCurrentRoomId,

    // Đồng bộ trạng thái phòng về chat.js.
    setRoomState: ({ type, target, roomId }) => {
      chatCurrentType = type;
      chatCurrentTarget = target;
      chatCurrentRoomId = roomId;
    },

    // Quản lý listener tin nhắn.
    stopMessageListener: chatStopMessageListener,

    setMessageUnsubscribe: unsubscribe => {
      chatMessageUnsubscribe = unsubscribe;
    },

    // Các hàm điều khiển giao diện.
    setMemberListExpanded: chatSetMemberListExpanded,
    updateHeader: chatUpdateHeader,
    updateActiveMember: chatUpdateActiveMember,
    setBackButton: chatSetBackButton,
    renderEmptyMessage: chatRenderEmptyMessage,
    renderMessages: chatRenderMessages,
    setStatus: chatSetStatus
  });

// Khởi tạo bộ quản lý gửi và hiển thị media.
chatMediaManager = createChatMediaManager({
  getCurrentUser: () => chatCurrentUser,
  getCurrentType: () => chatCurrentType,
  getCurrentRoomId: () => chatCurrentRoomId,

  // Lấy nội dung Reply hiện tại.
  getReplyPayload: () =>
    chatInteractions?.getReplyPayload() || null,

  // Xóa trạng thái Reply sau khi gửi thành công.
  clearReply: () =>
    chatInteractions?.clearReply(),

  // Dùng chung khu vực thông báo của Chat.
  setStatus: chatSetStatus,

  // Khóa nút gửi văn bản trong thời gian upload media.
  setSending: value => {
    chatSending = value;

    const button = chatElement("chat-send-message");

    if (button) {
      button.disabled = value;
    }
  }
});

// Khởi tạo các thao tác Reply, Recall và Like.
chatInteractions = createChatInteractions({
  getCurrentUser: () => chatCurrentUser,
  getCurrentType: () => chatCurrentType,
  getCurrentRoomId: () => chatCurrentRoomId,

  // Xử lý thu hồi tin nhắn.
  onRecall: async ({ type, roomId, messageId }) => {
  return await recallChatMediaMessage({
    type,
    roomId,
    messageId
  });
},

  // Xử lý Like / Unlike tin nhắn.
  onLike: async ({ type, roomId, messageId }) => {
    return await likeChatMessage({
      type,
      roomId,
      messageId
    });
  }
});

// Call Engine được tách riêng để không can thiệp luồng nhắn tin hiện tại.
chatCalls = createChatCalls({
  getCurrentUser: () => chatCurrentUser,
  getMembers: () => chatMembers,
  setStatus: chatSetStatus
});
chatCalls.init();

  chatBindEvents();
  chatProfileBindEvents();

  chatAuthUnsubscribe = onAuthStateChanged(
    auth,

    user => {
      chatResetSession();

      if (!user) {
        chatRenderEmptyMessage(
          "Vui lòng đăng nhập để sử dụng Chat."
        );

        chatSetMemberCount(0);

        return;
      }
      chatProfileLoad();
      chatStart(user);
      
    }
  );
}



// Hủy Chat khi rời trang.
export function destroyPage() {
  chatCleanup();

  // Hủy sự kiện và thu hồi Object URL media.
  chatMediaManager?.destroy();
  chatMediaManager = null;

  chatCalls?.destroy();
  chatCalls = null;

  chatInitialized = false;

}

