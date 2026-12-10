
import { ref, onValue} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-database.js";

/* =========================================================
   SMARTBOOK CHAT - MEMBERS MODULE
   - Lắng nghe danh sách thành viên Chat realtime từ RTDB.
   - Chỉ nhận UID, nickname và avatarUrl.
   - Không hiển thị tài khoản hiện tại.
========================================================= */

export function startChatMembers({
    rtdb,
    currentUser,
    onUpdate,
    onError
}) {
    if (
        !rtdb ||
        !currentUser?.uid
    ) {
        console.error("[Chat Members] Tham số chưa hợp lệ.");
        onError?.(new Error("INVALID_CHAT_MEMBERS_PARAMS"));
        return () => {};
    }

    let active = true;

    const membersRef = ref(rtdb, "chatMembers");

    const unsubscribe = onValue(
        membersRef,
        (snapshot) => {
            if (!active) return;

            const data = snapshot.val() || {};

            const members = Object.entries(data)
                .filter(([uid, member]) =>
                    uid !== currentUser.uid &&
                    member &&
                    typeof uid === "string"
                )
                .map(([uid, member]) => ({
                    uid,
                    displayName:
                        String(member.nickname || "").trim() ||
                        "Thành viên",
                    avatarUrl:
                        typeof member.avatarUrl === "string"
                            ? member.avatarUrl
                            : ""
                }));

            members.sort((a, b) =>
                a.displayName.localeCompare(b.displayName, "vi")
            );

            onUpdate?.(members);

            console.log(
                "[Chat Members] Realtime:",
                members.length,
                "thành viên"
            );
        },
        (error) => {
            if (!active) return;

            console.error(
                "[Chat Members] Lỗi lắng nghe RTDB:",
                error
            );

            onError?.(error);
        }
    );

    return () => {
        active = false;
        unsubscribe();

        console.log("[Chat Members] Đã ngừng lắng nghe realtime.");
    };
}
