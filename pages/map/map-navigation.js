
/* =========================================================
   SMARTBOOK MAP - VOICE NAVIGATION
   - Dẫn đường bằng GPS liên tục.
   - Chuyển hướng dẫn OSRM / Geoapify sang tiếng Việt.
   - Đọc chỉ dẫn bằng Speech Synthesis của trình duyệt.
   - Duy trì phiên khi chuyển trang SPA.
   - Chỉ kết thúc phiên khi người dùng nhấn Kết thúc
     hoặc tải lại toàn bộ ứng dụng.
   ========================================================= */

// =========================================================
// 1. TRẠNG THÁI PHIÊN DẪN ĐƯỜNG
// =========================================================

const NAV_CONFIG = {
  announceFar: 350,
  announceNear: 100,
  arriveDistance: 35,
  gpsOptions: {
    enableHighAccuracy: true,
    maximumAge: 1000,
    timeout: 15000
  }
};

const navState = {
  route: null,
  points: [],
  mode: "driving",
  steps: [],
  currentStepIndex: 0,

  watchId: null,
  active: false,
  paused: false,
  arrived: false,
  stopped: false,

  voiceEnabled: true,
  lastPosition: null,

  announcedFar: new Set(),
  announcedNear: new Set(),

  lastAnnouncement: "",
  lastAnnouncementTime: 0,

  lastDistanceToStep: null
};

// =========================================================
// 2. CÁC HÀM TIỆN ÍCH
// =========================================================

function navGetElement(id) {
  return document.getElementById(id);
}

function navDistanceMeters(a, b) {
  if (!a || !b) return Infinity;

  const toRad = (value) => value * Math.PI / 180;

  const lat1 = Number(a.lat);
  const lon1 = Number(a.lon);
  const lat2 = Number(b.lat);
  const lon2 = Number(b.lon);

  if (
    !Number.isFinite(lat1) ||
    !Number.isFinite(lon1) ||
    !Number.isFinite(lat2) ||
    !Number.isFinite(lon2)
  ) {
    return Infinity;
  }

  const earthRadius = 6371000;

  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);

  const value =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) *
    Math.cos(toRad(lat2)) *
    Math.sin(dLon / 2) ** 2;

  return earthRadius * 2 *
    Math.atan2(Math.sqrt(value), Math.sqrt(1 - value));
}

function navFormatDistance(distance) {
  if (!Number.isFinite(distance)) return "--";

  if (distance < 1000) {
    return `${Math.max(0, Math.round(distance))} m`;
  }

  return `${(distance / 1000).toFixed(1)} km`;
}

function navGetRoadName(step) {
  const name = step?.name ||
    step?.instruction?.streets?.join(", ") ||
    step?.instruction?.street ||
    "";

  return String(name).trim();
}

// =========================================================
// 3. CHUYỂN HƯỚNG DẪN OSRM SANG TIẾNG VIỆT
// =========================================================

function navTranslateOSRM(step, index, total) {
  const maneuver = step?.maneuver || {};
  const type = String(maneuver.type || "").toLowerCase();
  const modifier = String(
    maneuver.modifier || ""
  ).toLowerCase();

  const road = navGetRoadName(step);
  const roadText = road ? ` vào ${road}` : "";

  if (type === "depart") {
    return road
      ? `Bắt đầu di chuyển trên ${road}.`
      : "Bắt đầu di chuyển.";
  }

  if (type === "arrive") {
    if (modifier.includes("left")) {
      return "Bạn đã đến nơi. Điểm đến ở bên trái.";
    }

    if (modifier.includes("right")) {
      return "Bạn đã đến nơi. Điểm đến ở bên phải.";
    }

    return "Bạn đã đến điểm đích.";
  }

  if (type.includes("roundabout") || type === "rotary") {
    const exit = maneuver.exit
      ? `, đi theo lối ra thứ ${maneuver.exit}`
      : "";

    return `Đi vào vòng xuyến${exit}${roadText}.`;
  }

  if (type === "exit rotary") {
    return `Ra khỏi vòng xuyến${roadText}.`;
  }

  if (type === "merge") {
    return `Nhập vào đường${roadText}.`;
  }

  if (type === "fork") {
    if (modifier.includes("left")) {
      return `Tại chỗ phân nhánh, đi theo nhánh bên trái${roadText}.`;
    }

    if (modifier.includes("right")) {
      return `Tại chỗ phân nhánh, đi theo nhánh bên phải${roadText}.`;
    }

    return `Đi theo hướng chính${roadText}.`;
  }

  if (type === "on ramp") {
    return `Đi lên đường dẫn${roadText}.`;
  }

  if (type === "off ramp") {
    return `Rẽ ra đường nhánh${roadText}.`;
  }

  if (type === "new name" || type === "continue") {
    return road
      ? `Tiếp tục đi trên ${road}.`
      : "Tiếp tục đi thẳng.";
  }

  if (type === "turn" || type === "end of road") {
    if (modifier.includes("sharp left")) {
      return `Rẽ gắt sang trái${roadText}.`;
    }

    if (modifier.includes("slight left")) {
      return `Chếch trái${roadText}.`;
    }

    if (modifier.includes("left")) {
      return `Rẽ trái${roadText}.`;
    }

    if (modifier.includes("sharp right")) {
      return `Rẽ gắt sang phải${roadText}.`;
    }

    if (modifier.includes("slight right")) {
      return `Chếch phải${roadText}.`;
    }

    if (modifier.includes("right")) {
      return `Rẽ phải${roadText}.`;
    }

    if (modifier.includes("uturn")) {
      return `Quay đầu${roadText}.`;
    }

    return `Tiếp tục theo hướng hiện tại${roadText}.`;
  }

  if (type === "notification") {
    return road
      ? `Chú ý, tiếp tục đi trên ${road}.`
      : "Chú ý, tiếp tục theo tuyến đường.";
  }

  return road
    ? `Tiếp tục đi trên ${road}.`
    : "Tiếp tục theo tuyến đường.";
}

// =========================================================
// 4. CHUYỂN HƯỚNG DẪN GEOAPIFY SANG TIẾNG VIỆT
// =========================================================

function navTranslateGeoapify(step, index, total) {
  const instruction = step?.instruction || {};
  const type = String(instruction.type || "").toLowerCase();

  const road =
    instruction.streets?.join(", ") ||
    instruction.exitRoadName?.join(", ") ||
    "";

  const roadText = road ? ` vào ${road}` : "";

  if (
    type.includes("destinationreached") ||
    type.includes("arrive")
  ) {
    if (type.includes("left")) {
      return "Bạn đã đến nơi. Điểm đến ở bên trái.";
    }

    if (type.includes("right")) {
      return "Bạn đã đến nơi. Điểm đến ở bên phải.";
    }

    return "Bạn đã đến điểm đích.";
  }

  if (type.includes("roundabout")) {
    const exit = instruction.roundaboutExit;

    if (exit) {
      return `Đi vào vòng xuyến, chọn lối ra thứ ${exit}${roadText}.`;
    }

    return `Đi vào vòng xuyến${roadText}.`;
  }

  if (type.includes("start")) {
    return road
      ? `Bắt đầu di chuyển trên ${road}.`
      : "Bắt đầu di chuyển.";
  }

  if (type.includes("uturn")) {
    return `Quay đầu${roadText}.`;
  }

  if (type.includes("sharp")) {
    if (type.includes("left")) {
      return `Rẽ gắt sang trái${roadText}.`;
    }

    if (type.includes("right")) {
      return `Rẽ gắt sang phải${roadText}.`;
    }
  }

  if (type.includes("slight")) {
    if (type.includes("left")) {
      return `Chếch trái${roadText}.`;
    }

    if (type.includes("right")) {
      return `Chếch phải${roadText}.`;
    }
  }

  if (
    type.includes("left") ||
    type === "turnleft"
  ) {
    return `Rẽ trái${roadText}.`;
  }

  if (
    type.includes("right") ||
    type === "turnright"
  ) {
    return `Rẽ phải${roadText}.`;
  }

  if (
    type.includes("straight") ||
    type.includes("continue")
  ) {
    return road
      ? `Tiếp tục đi trên ${road}.`
      : "Tiếp tục đi thẳng.";
  }

  if (type.includes("merge")) {
    return `Nhập vào đường${roadText}.`;
  }

  if (type.includes("depart")) {
    return `Bắt đầu di chuyển${roadText}.`;
  }

  return road
    ? `Tiếp tục đi trên ${road}.`
    : "Tiếp tục theo tuyến đường.";
}

// =========================================================
// 5. CHUẨN HÓA CÁC BƯỚC CỦA TUYẾN ĐƯỜNG
// =========================================================

function navNormalizeRoute(route, mode) {
  const result = [];
  const coordinates =
    route?.geometry?.coordinates || [];

  // Ô TÔ: OSRM trả về route.legs[].steps[].
  if (mode === "driving" && Array.isArray(route?.legs)) {
    route.legs.forEach((leg) => {
      (leg.steps || []).forEach((step) => {
        const location =
          step?.maneuver?.location || null;

        result.push({
          text: navTranslateOSRM(
            step,
            result.length,
            0
          ),
          distance: Number(step.distance) || 0,
          duration: Number(step.duration) || 0,
          point: location
            ? {
                lat: Number(location[1]),
                lon: Number(location[0])
              }
            : null,
          type: String(step?.maneuver?.type || "")
            .toLowerCase()
        });
      });
    });

    return result.filter((step) => step.text);
  }

  // ĐI BỘ / XE MÁY: Geoapify trả về steps.
  const geoSteps = Array.isArray(route?.steps)
    ? route.steps
    : (route?.legs || []).flatMap((leg) => leg.steps || []);

  geoSteps.forEach((step, index) => {
    const instruction = step?.instruction || {};

    let coordinate = null;

    const toIndex = Number(step.toIndex);
    const fromIndex = Number(step.fromIndex);

    if (
      Number.isInteger(toIndex) &&
      toIndex >= 0 &&
      toIndex < coordinates.length
    ) {
      coordinate = coordinates[toIndex];
    } else if (
      Number.isInteger(fromIndex) &&
      fromIndex >= 0 &&
      fromIndex < coordinates.length
    ) {
      coordinate = coordinates[fromIndex];
    }

    result.push({
      text: navTranslateGeoapify(
        step,
        index,
        geoSteps.length
      ),
      distance: Number(step.distance) || 0,
      duration: Number(step.duration) || 0,
      point: coordinate
        ? {
            lat: Number(coordinate[1]),
            lon: Number(coordinate[0])
          }
        : null,
      type: String(instruction.type || "").toLowerCase()
    });
  });

  return result.filter((step) => step.text);
}

// =========================================================
// 6. PHÁT HƯỚNG DẪN BẰNG GIỌNG NÓI
// =========================================================


function navSpeak(message, force = false) {
  if (!message || !navState.voiceEnabled) return;

  if (
    !("speechSynthesis" in window) ||
    !("SpeechSynthesisUtterance" in window)
  ) {
    navUpdateMessage(
      "Trình duyệt không hỗ trợ giọng đọc."
    );
    return;
  }

  const voices = window.speechSynthesis.getVoices();

  // Chỉ chấp nhận giọng đọc tiếng Việt.
  const vietnameseVoice = voices.find((voice) =>
    /^vi([-_]|$)/i.test(voice.lang)
  );

  if (!vietnameseVoice) {
    navUpdateMessage(
      "Máy tính chưa có giọng đọc tiếng Việt. " +
      "Anh cần cài thêm Vietnamese Speech Voice trong Windows."
    );
    return;
  }

  const now = Date.now();

  if (
    !force &&
    navState.lastAnnouncement === message &&
    now - navState.lastAnnouncementTime < 5000
  ) {
    return;
  }

  window.speechSynthesis.cancel();

  const utterance =
    new SpeechSynthesisUtterance(message);

  utterance.voice = vietnameseVoice;
  utterance.lang = "vi-VN";
  utterance.rate = 0.95;
  utterance.pitch = 1;
  utterance.volume = 1;

  window.speechSynthesis.speak(utterance);

  navState.lastAnnouncement = message;
  navState.lastAnnouncementTime = now;
}


// =========================================================
// 7. GIAO DIỆN DẪN ĐƯỜNG
// =========================================================

function navCreateInterface() {
  const summary = navGetElement("map-route-summary");
  const map = navGetElement("smartbook-map");

  if (!summary || !map) return;

  if (!navGetElement("map-navigation-panel")) {
    summary.insertAdjacentHTML(
      "beforeend",
      `
      <section
        id="map-navigation-panel"
        class="map-navigation-panel"
      >
        <div class="map-navigation-heading">
          <div>
            <span class="map-navigation-eyebrow">
              SMARTBOOK NAVIGATION
            </span>
            <h3>Dẫn đường bằng giọng nói</h3>
          </div>

          <span
            id="map-navigation-status"
            class="map-navigation-status"
          >
            Chưa bắt đầu
          </span>
        </div>

        <div class="map-navigation-current">
          <div class="map-navigation-current-icon">
            <span id="map-navigation-direction">↑</span>
          </div>

          <div class="map-navigation-current-content">
            <strong id="map-navigation-instruction">
              Hãy tính lộ trình trước khi bắt đầu.
            </strong>

            <span id="map-navigation-distance">
              Chưa có dữ liệu dẫn đường
            </span>
          </div>
        </div>

        <div class="map-navigation-actions">
          <button
            type="button"
            id="map-navigation-start"
            class="map-navigation-button primary"
            disabled
          >
            <span>▶</span> Bắt đầu
          </button>

          <button
            type="button"
            id="map-navigation-pause"
            class="map-navigation-button"
            hidden
          >
            <span>Ⅱ</span> Tạm dừng
          </button>

          <button
            type="button"
            id="map-navigation-continue"
            class="map-navigation-button primary"
            hidden
          >
            <span>▶</span> Tiếp tục
          </button>

          <button
            type="button"
            id="map-navigation-stop"
            class="map-navigation-button danger"
            hidden
          >
            <span>■</span> Kết thúc
          </button>
        </div>

        <div class="map-navigation-options">
          <label>
            <input
              type="checkbox"
              id="map-navigation-voice"
              checked
            >
            <span>Giọng nói</span>
          </label>

          <button
            type="button"
            id="map-navigation-replay"
            class="map-navigation-replay"
            disabled
          >
            <span>↻</span> Đọc lại
          </button>
        </div>

        <p
          id="map-navigation-message"
          class="map-navigation-message"
          aria-live="polite"
        >
          Sẵn sàng dẫn đường.
        </p>
      </section>
      `
    );
  }

  if (!navGetElement("map-navigation-overlay")) {
    map.insertAdjacentHTML(
      "beforeend",
      `
      <div
        id="map-navigation-overlay"
        class="map-navigation-overlay"
        hidden
        aria-live="polite"
      >
        <div class="map-navigation-overlay-icon">
          <span id="map-navigation-overlay-direction">↑</span>
        </div>

        <div class="map-navigation-overlay-content">
          <strong id="map-navigation-overlay-instruction">
            Đang chờ dẫn đường
          </strong>

          <span id="map-navigation-overlay-distance"></span>
        </div>
      </div>
      `
    );
  }

  navBindInterfaceEvents();
  navRender();
}

// =========================================================
// 8. GẮN SỰ KIỆN GIAO DIỆN
// =========================================================

function navBindInterfaceEvents() {
  const start = navGetElement("map-navigation-start");
  const pause = navGetElement("map-navigation-pause");
  const resume = navGetElement("map-navigation-continue");
  const stop = navGetElement("map-navigation-stop");
  const voice = navGetElement("map-navigation-voice");
  const replay = navGetElement("map-navigation-replay");

  if (start && !start.dataset.bound) {
    start.addEventListener("click", navStart);
    start.dataset.bound = "1";
  }

  if (pause && !pause.dataset.bound) {
    pause.addEventListener("click", navPause);
    pause.dataset.bound = "1";
  }

  if (resume && !resume.dataset.bound) {
    resume.addEventListener("click", navContinue);
    resume.dataset.bound = "1";
  }

  if (stop && !stop.dataset.bound) {
    stop.addEventListener("click", navStop);
    stop.dataset.bound = "1";
  }

  if (voice && !voice.dataset.bound) {
    voice.addEventListener("change", () => {
      navState.voiceEnabled = voice.checked;

      if (!navState.voiceEnabled) {
        window.speechSynthesis?.cancel();
        navUpdateMessage("Đã tắt giọng nói.");
      } else {
        navUpdateMessage("Đã bật giọng nói.");
      }
    });

    voice.dataset.bound = "1";
  }

  if (replay && !replay.dataset.bound) {
    replay.addEventListener("click", () => {
      const step =
        navState.steps[navState.currentStepIndex];

      if (step) navSpeak(step.text, true);
    });

    replay.dataset.bound = "1";
  }
}

// =========================================================
// 9. CẬP NHẬT NỘI DUNG GIAO DIỆN
// =========================================================

function navUpdateMessage(message) {
  const element = navGetElement(
    "map-navigation-message"
  );

  if (element) element.textContent = message;
}

function navGetDirectionSymbol(step) {
  const text = String(step?.text || "").toLowerCase();

  if (text.includes("trái")) return "↰";
  if (text.includes("phải")) return "↱";
  if (text.includes("quay đầu")) return "↶";
  if (text.includes("vòng xuyến")) return "⟳";
  if (text.includes("đến nơi")) return "◎";

  return "↑";
}

function navRender() {
  const step =
    navState.steps[navState.currentStepIndex];

  const instruction = navGetElement(
    "map-navigation-instruction"
  );

  const distance = navGetElement(
    "map-navigation-distance"
  );

  const direction = navGetElement(
    "map-navigation-direction"
  );

  const status = navGetElement(
    "map-navigation-status"
  );

  const start = navGetElement("map-navigation-start");
  const pause = navGetElement("map-navigation-pause");
  const resume = navGetElement("map-navigation-continue");
  const stop = navGetElement("map-navigation-stop");
  const replay = navGetElement("map-navigation-replay");
  const voice = navGetElement("map-navigation-voice");

  const overlay = navGetElement(
    "map-navigation-overlay"
  );

  if (voice) voice.checked = navState.voiceEnabled;

  if (instruction) {
    instruction.textContent = step
      ? step.text
      : "Hãy tính lộ trình trước khi bắt đầu.";
  }

  if (direction) {
    direction.textContent = navGetDirectionSymbol(step);
  }

  if (distance) {
    distance.textContent = step
      ? `Bước ${navState.currentStepIndex + 1}/${navState.steps.length}`
      : "Chưa có dữ liệu dẫn đường";
  }

  if (status) {
    status.textContent = navState.arrived
      ? "Đã đến nơi"
      : navState.active
        ? "Đang dẫn đường"
        : navState.paused
          ? "Đang tạm dừng"
          : navState.stopped
            ? "Đã kết thúc"
            : navState.steps.length
              ? "Sẵn sàng"
              : "Chưa bắt đầu";
  }

  if (start) {
    start.hidden = navState.active || navState.paused ||
      navState.arrived || navState.stopped;

    start.disabled = !navState.steps.length;
  }

  if (pause) pause.hidden = !navState.active;

  if (resume) resume.hidden = !navState.paused;

  if (stop) {
    stop.hidden = !navState.active && !navState.paused;
  }

  if (replay) {
    replay.disabled = !step;
  }

  const overlayInstruction = navGetElement(
    "map-navigation-overlay-instruction"
  );

  const overlayDirection = navGetElement(
    "map-navigation-overlay-direction"
  );

  const overlayDistance = navGetElement(
    "map-navigation-overlay-distance"
  );

  if (overlay) {
    overlay.hidden =
      !navState.active &&
      !navState.paused &&
      !navState.arrived;
  }

  if (overlayInstruction) {
    overlayInstruction.textContent = step?.text ||
      "Đang chờ dẫn đường";
  }

  if (overlayDirection) {
    overlayDirection.textContent =
      navGetDirectionSymbol(step);
  }

  if (overlayDistance) {
    overlayDistance.textContent = distance?.textContent || "";
  }
}

// =========================================================
// 10. BẮT ĐẦU / TẠM DỪNG / TIẾP TỤC / KẾT THÚC
// =========================================================

function navStart() {
  if (!navState.steps.length) {
    navUpdateMessage("Anh cần tính lộ trình trước.");
    return;
  }

  if (!navigator.geolocation) {
    navUpdateMessage(
      "Trình duyệt không hỗ trợ định vị GPS."
    );
    return;
  }

  navState.currentStepIndex = 0;
  navState.active = true;
  navState.paused = false;
  navState.arrived = false;
  navState.stopped = false;

  navState.announcedFar.clear();
  navState.announcedNear.clear();

  navStartGpsWatch();
  navRender();

  const firstStep = navState.steps[0];

  if (firstStep) {
    navSpeak(
      `Bắt đầu dẫn đường. ${firstStep.text}`,
      true
    );
  }

  navUpdateMessage(
    "Đang theo dõi vị trí GPS để hướng dẫn anh."
  );
}

function navStartGpsWatch() {
  if (navState.watchId !== null) return;

  navState.watchId =
    navigator.geolocation.watchPosition(
      navHandlePosition,
      navHandleGpsError,
      NAV_CONFIG.gpsOptions
    );
}

function navPause() {
  if (!navState.active) return;

  navState.active = false;
  navState.paused = true;

  navStopGpsWatch();
  window.speechSynthesis?.cancel();

  navRender();
  navUpdateMessage("Đã tạm dừng dẫn đường.");
}

function navContinue() {
  if (!navState.paused || navState.arrived) return;

  navState.paused = false;
  navState.active = true;

  navStartGpsWatch();
  navRender();

  const step =
    navState.steps[navState.currentStepIndex];

  if (step) {
    navSpeak(`Tiếp tục dẫn đường. ${step.text}`, true);
  }

  navUpdateMessage("Đang tiếp tục dẫn đường.");
}

function navStop() {
  navStopGpsWatch();

  window.speechSynthesis?.cancel();

  navState.active = false;
  navState.paused = false;
  navState.stopped = true;
  navState.arrived = false;

  navRender();
  navUpdateMessage("Đã kết thúc phiên dẫn đường.");
}

function navStopGpsWatch() {
  if (navState.watchId !== null) {
    navigator.geolocation.clearWatch(
      navState.watchId
    );

    navState.watchId = null;
  }
}

// =========================================================
// 11. XỬ LÝ VỊ TRÍ GPS VÀ TIẾN TRÌNH TUYẾN ĐƯỜNG
// =========================================================

function navHandlePosition(position) {
  if (!navState.active) return;

  const current = {
    lat: position.coords.latitude,
    lon: position.coords.longitude
  };

  navState.lastPosition = current;

  // Tính khoảng cách đến bước đang thực hiện.
  let currentStep =
    navState.steps[navState.currentStepIndex];

  if (!currentStep) return;

  let distance = navDistanceMeters(
    current,
    currentStep.point
  );

  navState.lastDistanceToStep = distance;

  // Đã đến gần điểm chuyển hướng hiện tại.
  if (
    Number.isFinite(distance) &&
    distance <= NAV_CONFIG.arriveDistance
  ) {
    if (
      navState.currentStepIndex <
      navState.steps.length - 1
    ) {
      navState.currentStepIndex++;

      currentStep =
        navState.steps[navState.currentStepIndex];

      navState.lastDistanceToStep =
        navDistanceMeters(current, currentStep.point);

      navRender();

      navSpeak(currentStep.text);
      navUpdateMessage("Đã cập nhật hướng đi tiếp theo.");

      distance = navState.lastDistanceToStep;
    } else {
      navArrive();
      return;
    }
  }

  // Thông báo trước điểm rẽ tiếp theo.
  const nextIndex = navState.currentStepIndex + 1;
  const nextStep = navState.steps[nextIndex];

  if (nextStep?.point) {
    const nextDistance = navDistanceMeters(
      current,
      nextStep.point
    );

    if (
      nextDistance <= NAV_CONFIG.announceFar &&
      nextDistance > NAV_CONFIG.announceNear &&
      !navState.announcedFar.has(nextIndex)
    ) {
      navState.announcedFar.add(nextIndex);

      navSpeak(
        `Sắp tới. ${nextStep.text}`
      );
    }

    if (
      nextDistance <= NAV_CONFIG.announceNear &&
      !navState.announcedNear.has(nextIndex)
    ) {
      navState.announcedNear.add(nextIndex);

      navSpeak(
        `Trong khoảng một trăm mét nữa. ${nextStep.text}`
      );
    }
  }

  navUpdateCurrentDistance(distance);
}

// =========================================================
// 12. CẬP NHẬT KHOẢNG CÁCH HIỂN THỊ
// =========================================================

function navUpdateCurrentDistance(distance) {
  const element = navGetElement(
    "map-navigation-distance"
  );

  if (!element) return;

  const step =
    navState.steps[navState.currentStepIndex];

  if (!step) return;

  element.textContent =
    `${navFormatDistance(distance)} · ` +
    `Bước ${navState.currentStepIndex + 1}/${navState.steps.length}`;

  const overlayDistance = navGetElement(
    "map-navigation-overlay-distance"
  );

  if (overlayDistance) {
    overlayDistance.textContent =
      navFormatDistance(distance);
  }
}

// =========================================================
// 13. THÔNG BÁO ĐÃ ĐẾN NƠI
// =========================================================

function navArrive() {
  if (navState.arrived) return;

  navState.arrived = true;
  navState.active = false;
  navState.paused = false;

  navStopGpsWatch();

  navRender();

  navUpdateMessage("Anh đã đến điểm đích.");

  navSpeak("Bạn đã đến nơi. Kết thúc hành trình.", true);
}

// =========================================================
// 14. XỬ LÝ LỖI GPS
// =========================================================

function navHandleGpsError(error) {
  let message = "Không thể cập nhật vị trí GPS.";

  if (error?.code === 1) {
    message =
      "Chưa được cấp quyền GPS. Hãy cho phép trình duyệt truy cập vị trí.";
  } else if (error?.code === 2) {
    message =
      "Thiết bị chưa xác định được vị trí. Đang chờ tín hiệu GPS.";
  } else if (error?.code === 3) {
    message =
      "GPS phản hồi chậm. Hệ thống sẽ tiếp tục chờ vị trí.";
  }

  navUpdateMessage(message);
}

// =========================================================
// 15. API TÍCH HỢP VỚI map.js
// =========================================================

/**
 * Khởi tạo giao diện khi mở trang Map.
 * Không dừng phiên GPS đang chạy khi quay lại trang.
 */
export function mapNavigationInitialize() {
  navCreateInterface();
  navRender();
}

/**
 * Nhận tuyến đường mới sau khi mapFetchRoute hoàn tất.
 * @param {Object} route - Kết quả OSRM hoặc Geoapify.
 * @param {Array} points - Các điểm của hành trình.
 * @param {string} mode - driving, walk hoặc motorcycle.
 */
export function mapNavigationSetRoute(
  route,
  points,
  mode = "driving"
) {
  // Nếu đang dẫn đường mà tính tuyến mới,
  // kết thúc phiên cũ để tránh dùng nhầm chỉ dẫn.
  navStopGpsWatch();
  window.speechSynthesis?.cancel();

  navState.route = route;
  navState.points = Array.isArray(points) ? points : [];
  navState.mode = mode;

  navState.steps = navNormalizeRoute(route, mode);

  navState.currentStepIndex = 0;
  navState.active = false;
  navState.paused = false;
  navState.arrived = false;
  navState.stopped = false;

  navState.announcedFar.clear();
  navState.announcedNear.clear();

  navState.lastDistanceToStep = null;

  navRender();

  if (!navState.steps.length) {
    navUpdateMessage(
      "Tuyến đường đã có nhưng dịch vụ chưa trả về các bước hướng dẫn."
    );
  } else {
    navUpdateMessage(
      `Đã sẵn sàng hướng dẫn ${navState.steps.length} bước.`
    );
  }
}

/**
 * Trả về trạng thái phiên dẫn đường hiện tại.
 */
export function mapNavigationGetState() {
  return {
    active: navState.active,
    paused: navState.paused,
    arrived: navState.arrived,
    stopped: navState.stopped,
    voiceEnabled: navState.voiceEnabled,
    currentStepIndex: navState.currentStepIndex,
    totalSteps: navState.steps.length
  };
}

/**
 * Chỉ làm mới giao diện khi rời trang.
 * Không dừng watchPosition để phiên dẫn đường
 * tiếp tục hoạt động trong nền SPA.
 */
export function mapNavigationDestroyUI() {
  // Cố ý không gọi navStopGpsWatch() tại đây.
  // Cố ý không xóa trạng thái navState.
}
