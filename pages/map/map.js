
/* =========================================================
   SMARTBOOK - MAP PAGE
   File: pages/map/map.js

   Giai đoạn 1:
   - Đồng bộ với map.html và map.css
   - Tìm kiếm địa điểm demo
   - Xác định vị trí GPS
   - Đổi điểm đi / điểm đến
   - Kiểm tra thông tin lộ trình
   - Điều khiển giao diện bản đồ

   Chưa tích hợp Leaflet / Geocoding / Routing API.
   ========================================================= */
import { auth, db } from "../../js/firebase-config.js";
import { doc, getDoc} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-firestore.js";
import { personGetMapShareProfile } from "../person/person.js";
import { mapNavigationInitialize, mapNavigationSetRoute, mapNavigationDestroyUI} from "./map-navigation.js";

let mapPageAbortController = null;
/* =========================================================
   TÌM NGƯỜI - QUẢN LÝ CHIA SẺ VỊ TRÍ THÀNH VIÊN
   ========================================================= */

// Địa chỉ Realtime Database của dự án Smartbook.
const MAP_PEOPLE_RTDB_URL =
  "https://smartbook-141d6-default-rtdb.asia-southeast1.firebasedatabase.app";

// Chu kỳ cập nhật vị trí và thời hạn dữ liệu.
const MAP_PEOPLE_UPDATE_INTERVAL = 10000;
const MAP_PEOPLE_EXPIRE_TIME = 120000;

// Trạng thái chia sẻ vị trí của tài khoản hiện tại.
let mapPeopleSharingEnabled = false;

// Timer cập nhật vị trí của tôi.
let mapPeopleUpdateTimer = null;

// Timer tải vị trí các thành viên.
let mapPeopleRefreshTimer = null;

// Lớp marker riêng cho thành viên Smartbook.
let mapPeopleLayer = null;

// Ngăn các yêu cầu tải dữ liệu cũ ghi đè dữ liệu mới.
let mapPeopleRequestId = 0;

// Quản lý bản đồ Leaflet và các lớp hiển thị.

let smartbookLeafletMap = null;
let mapRouteLayer = null;
let mapGpsLayer = null;

// Trạng thái GPS và tọa độ gần nhất trong phiên ứng dụng.
// Không lưu localStorage để lần mở ứng dụng mới mặc định tắt GPS.
let mapGpsActive = false;
let mapLastGpsPosition = null;

let mapLeafletLoading = null;
// Quản lý lớp địa điểm khám phá xung quanh.
let mapNearbyLayer = null;
let mapNearbySelectedCategory = "";
let mapNearbyPlaces = [];
// =========================================================
// AUTOCOMPLETE TÌM ĐỊA ĐIỂM
// =========================================================

// Bộ đếm để bỏ qua kết quả tìm kiếm cũ.
let mapSearchRequestId = 0;

// Timer trì hoãn tìm kiếm khi người dùng đang nhập.
let mapSearchDebounceTimer = null;
// Quản lý yêu cầu tải chi tiết địa điểm.
// Chỉ cho phép kết quả của lần chọn mới nhất cập nhật modal.
let mapPlaceDetailsRequestId = 0;

// Trạng thái GPS trong phiên Smartbook hiện tại.
// Hai biến này tồn tại khi chuyển trang SPA,
// nhưng tự trở về mặc định khi tải lại ứng dụng.
let mapGpsEnabled = false;
//let mapLastGpsPosition = null;

const MAP_DEFAULT_CENTER = [16.0, 106.0];
const MAP_DEFAULT_ZOOM = 6;

// Khóa lưu địa điểm yêu thích và lịch sử tìm kiếm trên trình duyệt.
const MAP_FAVORITES_STORAGE_KEY = "smartbook-map-favorites-v1";
const MAP_HISTORY_STORAGE_KEY = "smartbook-map-history-v1";

// Giới hạn số mục lịch sử để dữ liệu không tăng vô hạn.
const MAP_HISTORY_LIMIT = 30;

/* =========================================================
   SMARTBOOK MAP - XÁC THỰC NGƯỜI DÙNG
   Lấy Firebase ID Token của tài khoản đang đăng nhập.
   Dùng token này khi gọi các API Tìm người.
   ========================================================= */
async function mapGetFirebaseIdToken() {
  const user = auth.currentUser;

  if (!user) {
    throw new Error(
      "Anh cần đăng nhập Smartbook để sử dụng tính năng Bản đồ."
    );
  }

  return await user.getIdToken();
}

// Tạo headers xác thực cho mọi request đến Smartbook Map API.
async function mapApiHeaders(extraHeaders = {}) {
  const token = await mapGetFirebaseIdToken();

  return {
    Accept: "application/json",
    Authorization: `Bearer ${token}`,
    ...extraHeaders
  };
}

/* =========================================================
   1. SELECTORS
   ========================================================= */

const MAP_SELECTORS = {
  locateButton: "#map-locate-btn",

  searchInput: "#map-place-search",
  searchClear: "#map-search-clear",
  searchResults: "#map-search-results",

  origin: "#map-route-origin",
  destination: "#map-route-destination",

  useCurrentLocation: "#map-use-current-location",
  swapRoute: "#map-swap-route",
  calculateRoute: "#map-calculate-route",

  routeMessage: "#map-route-message",
  routeSummary: "#map-route-summary",
  routeDistance: "#map-route-distance",
  routeDuration: "#map-route-duration",
  routeDestinationLabel: "#map-route-destination-label",

  resetView: "#map-reset-view",
  fullscreen: "#map-fullscreen-btn",

  mapCanvas: "#smartbook-map",
  mapViewStatus: "#map-view-status",
  locationStatus: "#map-location-status",
  // Nearby places
  nearbyCategories: "#map-nearby-categories",
  nearbyRadius: "#map-nearby-radius",
  nearbySearchButton: "#map-nearby-search-btn",
  nearbyStatus: "#map-nearby-status",
  nearbyResults: "#map-nearby-results",
// favorit places
favoritesList: "#map-favorites-list",
historyList: "#map-history-list",
historyClear: "#map-history-clear"
};

/* =========================================================
   2. DOM HELPERS
   ========================================================= */

function mapGetElement(selector) {
  return document.querySelector(selector);
}

function mapSetText(selector, value) {
  const element = mapGetElement(selector);

  if (element) {
    element.textContent = value;
  }
}

function mapSetVisible(selector, visible) {
  const element = mapGetElement(selector);

  if (element) {
    element.hidden = !visible;
  }
}

function mapSetRouteMessage(message, type = "info") {
  const element = mapGetElement(MAP_SELECTORS.routeMessage);

  if (!element) return;

  element.textContent = message;
  element.dataset.type = type;
}

function mapSetViewStatus(message) {
  mapSetText(MAP_SELECTORS.mapViewStatus, message);
}

function mapSetLocationStatus(message) {
  mapSetText(MAP_SELECTORS.locationStatus, message);
}

function mapClearSearchResults() {
  const results = mapGetElement(MAP_SELECTORS.searchResults);

  if (!results) return;

  results.replaceChildren();
  results.hidden = true;
}

/* =========================================================
   LEAFLET - LOAD LIBRARY AND INITIALIZE MAP
   ========================================================= */

// Tải CSS và JavaScript của Leaflet từ CDN.
function mapLoadLeaflet() {
  if (window.L) {
    return Promise.resolve(window.L);
  }

  if (mapLeafletLoading) {
    return mapLeafletLoading;
  }

  mapLeafletLoading = new Promise((resolve, reject) => {
    const cssId = "smartbook-leaflet-css";
    const scriptId = "smartbook-leaflet-js";

    // Nạp CSS Leaflet nếu chưa có.
    if (!document.getElementById(cssId)) {
      const link = document.createElement("link");

      link.id = cssId;
      link.rel = "stylesheet";
      link.href =
        "https://unpkg.com/leaflet@1.9.4/dist/leaflet.css";

      document.head.appendChild(link);
    }

    // Nếu script đã tồn tại nhưng chưa tải xong, chờ nó.
    const existingScript = document.getElementById(scriptId);

    if (existingScript) {
      existingScript.addEventListener("load", () => {
        window.L ? resolve(window.L) : reject(
          new Error("Không thể khởi tạo thư viện Leaflet.")
        );
      }, { once: true });

      existingScript.addEventListener("error", () => {
        reject(new Error("Không tải được thư viện Leaflet."));
      }, { once: true });

      return;
    }

    const script = document.createElement("script");

    script.id = scriptId;
    script.src =
      "https://unpkg.com/leaflet@1.9.4/dist/leaflet.js";
    script.async = true;

    script.onload = () => {
      if (window.L) {
        resolve(window.L);
      } else {
        reject(new Error("Leaflet đã tải nhưng không khả dụng."));
      }
    };

    script.onerror = () => {
      reject(new Error("Không tải được thư viện Leaflet."));
    };

    document.head.appendChild(script);
  }).catch((error) => {
    mapLeafletLoading = null;
    throw error;
  });

  return mapLeafletLoading;
}


// Khởi tạo bản đồ thật trong khung #smartbook-map.
async function mapInitializeLeaflet() {
  const canvas = mapGetElement(MAP_SELECTORS.mapCanvas);

  if (!canvas) return;

  try {
    const L = await mapLoadLeaflet();

// Không khởi tạo bản đồ nếu người dùng đã rời trang Map.
if (
  mapPageAbortController?.signal.aborted ||
  mapGetElement(MAP_SELECTORS.mapCanvas) !== canvas
) {
  return;
}
    // Nếu bản đồ đã được khởi tạo thì chỉ cập nhật kích thước.
    if (smartbookLeafletMap) {
      setTimeout(() => {
        smartbookLeafletMap?.invalidateSize();
      }, 150);

      return;
    }

    // Bỏ giao diện chờ khởi tạo.
    canvas.querySelector(".map-placeholder")?.remove();

    smartbookLeafletMap = L.map(canvas, {
      zoomControl: true,
      scrollWheelZoom: true
    }).setView(MAP_DEFAULT_CENTER, MAP_DEFAULT_ZOOM);

    // Bản đồ nền OpenStreetMap.
    L.tileLayer(
      "https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png",
      {
        maxZoom: 19,
        attribution:
          '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a>'
      }
    ).addTo(smartbookLeafletMap);

    // Hai nhóm lớp độc lập: tuyến đường và vị trí GPS.
    mapRouteLayer = L.layerGroup().addTo(smartbookLeafletMap);
    mapGpsLayer = L.layerGroup().addTo(smartbookLeafletMap);

    
// Lớp địa điểm xung quanh độc lập với GPS và tuyến đường.
mapNearbyLayer = L.layerGroup().addTo(smartbookLeafletMap);

// Khôi phục trạng thái GPS nếu trước đó đã bật.
if (mapGpsEnabled && mapLastGpsPosition) {
  mapShowCurrentLocation(
    mapLastGpsPosition.lat,
    mapLastGpsPosition.lon
  );

  mapSetGpsButtonState(true);
} else {
  mapSetGpsButtonState(false);
}

// Khôi phục trạng thái GPS khi quay lại trang Map.
mapSetGpsButtonState(mapGpsActive);

if (mapGpsActive && mapLastGpsPosition) {
  // Hiển thị lại marker và đưa bản đồ đến vị trí gần nhất.
  mapShowCurrentLocation(
    mapLastGpsPosition.lat,
    mapLastGpsPosition.lon,
    true
  );

  mapSetViewStatus("Đã khôi phục vị trí GPS");
} else {
  mapSetViewStatus("Bản đồ đã sẵn sàng");
}


    // Cập nhật kích thước sau khi giao diện trang được hiển thị.
    setTimeout(() => {
      smartbookLeafletMap?.invalidateSize();
    }, 200);

  } catch (error) {
    console.error("Smartbook Leaflet error:", error);

    mapSetViewStatus("Không tải được bản đồ");

    mapSetRouteMessage(
      "Không thể tải bản đồ. Anh kiểm tra kết nối Internet rồi thử tải lại trang.",
      "warning"
    );
  }
}


// Đưa bản đồ đến một tọa độ.
function mapFlyTo(latitude, longitude, zoom = 15) {
  if (!smartbookLeafletMap) return;

  smartbookLeafletMap.flyTo(
    [latitude, longitude],
    zoom,
    { duration: 1 }
  );
}



/* =========================================================
   HIỂN THỊ VỊ TRÍ GPS TRÊN BẢN ĐỒ
   shouldFly = false: chỉ cập nhật marker, không di chuyển bản đồ.
   ========================================================= */

function mapShowCurrentLocation(
  latitude,
  longitude,
  shouldFly = true
) {
  if (!window.L || !smartbookLeafletMap || !mapGpsLayer) {
    return;
  }

  mapGpsLayer.clearLayers();

  window.L.circleMarker(
    [latitude, longitude],
    {
      radius: 9,
      color: "#ffffff",
      weight: 3,
      fillColor: "#3196C8",
      fillOpacity: 1
    }
  )
    .bindPopup("Vị trí hiện tại của anh")
    .addTo(mapGpsLayer);

  if (shouldFly) {
    mapFlyTo(latitude, longitude, 16);
  }
}


// =======================================================
// VẼ LỘ TRÌNH VÀ ĐÁNH DẤU CÁC ĐIỂM DỪNG
// =======================================================

function mapDrawRoute(
  geometry,
  origin,
  destination,
  stops = []
) {
  if (
    !window.L ||
    !smartbookLeafletMap ||
    !mapRouteLayer ||
    !geometry
  ) {
    return;
  }

  mapRouteLayer.clearLayers();

  // Vẽ đường đi.
  const routeLine = window.L.geoJSON(geometry, {
    style: {
      color: "#F28C28",
      weight: 6,
      opacity: 0.9,
      lineCap: "round",
      lineJoin: "round"
    }
  }).addTo(mapRouteLayer);

  // Điểm xuất phát.
  window.L.circleMarker(
    [origin.lat, origin.lon],
    {
      radius: 8,
      color: "#ffffff",
      weight: 3,
      fillColor: "#36a879",
      fillOpacity: 1
    }
  )
    .bindPopup("Điểm xuất phát")
    .addTo(mapRouteLayer);

  // Các điểm dừng trung gian.
  stops.forEach((stop, index) => {
    const number = index + 1;

    const stopIcon = window.L.divIcon({
      className: "map-route-stop-marker",
      html: `
        <div style="
          width: 30px;
          height: 30px;
          border-radius: 50%;
          background: #7651B5;
          color: #ffffff;
          border: 3px solid #ffffff;
          box-shadow: 0 2px 8px rgba(0,0,0,.3);
          display: flex;
          align-items: center;
          justify-content: center;
          font-size: 13px;
          font-weight: 700;
        ">${number}</div>
      `,
      iconSize: [30, 30],
      iconAnchor: [15, 15]
    });

    window.L.marker(
      [stop.lat, stop.lon],
      { icon: stopIcon }
    )
      .bindPopup(`Điểm dừng ${number}`)
      .addTo(mapRouteLayer);
  });

  // Điểm đến.
  window.L.circleMarker(
    [destination.lat, destination.lon],
    {
      radius: 8,
      color: "#ffffff",
      weight: 3,
      fillColor: "#ef747e",
      fillOpacity: 1
    }
  )
    .bindPopup("Điểm đến")
    .addTo(mapRouteLayer);

  // Tự động căn khung để thấy toàn bộ tuyến đường.
  const bounds = routeLine.getBounds();

  if (bounds.isValid()) {
    smartbookLeafletMap.fitBounds(bounds, {
      padding: [45, 45],
      maxZoom: 16
    });
  }
}


/* =========================================================
   NEARBY PLACES - KHÁM PHÁ ĐỊA ĐIỂM XUNG QUANH
   ========================================================= */

// Khoảng cách giữa hai tọa độ theo công thức Haversine.
function mapNearbyCalculateDistance(lat1, lon1, lat2, lon2) {
  const toRad = value => value * Math.PI / 180;
  const earthRadius = 6371000;

  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);

  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) *
    Math.cos(toRad(lat2)) *
    Math.sin(dLon / 2) ** 2;

  return earthRadius * 2 * Math.atan2(
    Math.sqrt(a),
    Math.sqrt(1 - a)
  );
}


// Lấy tâm bản đồ hiện tại làm tâm tìm kiếm.

function mapNearbyGetCenter() {
  // Ưu tiên vị trí GPS đã lưu ở ô điểm xuất phát.
  const origin = mapGetElement(MAP_SELECTORS.origin);
  const gpsLocation = mapGetStoredCoordinates(origin);

  if (origin?.dataset.locationType === "gps" && gpsLocation) {
    return gpsLocation;
  }

  // Nếu chưa có GPS thì dùng tâm bản đồ đang xem.
  if (!smartbookLeafletMap) {
    throw new Error("Bản đồ chưa sẵn sàng.");
  }

  const center = smartbookLeafletMap.getCenter();

  return {
    lat: center.lat,
    lon: center.lng
  };
}



// Hiển thị trạng thái tìm kiếm.
function mapNearbySetStatus(message, type = "info") {
  const element = mapGetElement(MAP_SELECTORS.nearbyStatus);

  if (!element) return;

  element.textContent = message;
  element.dataset.type = type;
}


// Tạo nội dung popup an toàn bằng DOM.
function mapNearbyCreatePopup(place) {
  const container = document.createElement("div");

  const title = document.createElement("strong");
  title.textContent = place.name;

  const address = document.createElement("p");
  address.textContent = place.address || place.category;

  const distance = document.createElement("small");
  distance.textContent =
    mapFormatDistance(place.distance || 0);

  container.append(title, address, distance);

  return container;
}


// Vẽ các địa điểm tìm được lên bản đồ.
function mapNearbyDrawPlaces(places) {
  if (!window.L || !mapNearbyLayer) return;

  mapNearbyLayer.clearLayers();

  places.forEach((place) => {
    const marker = window.L.circleMarker(
      [place.lat, place.lon],
      {
        radius: 8,
        color: "#ffffff",
        weight: 2,
        fillColor: "#7651B5",
        fillOpacity: 0.95
      }
    );

    marker
      .bindPopup(mapNearbyCreatePopup(place))
      .addTo(mapNearbyLayer);

    place.marker = marker;
  });
}


// Chọn địa điểm để xem trên bản đồ.

// Đưa bản đồ đến địa điểm được chọn và hiển thị trạng thái.

// Đưa bản đồ đến địa điểm được chọn và hiển thị trạng thái.


function mapNearbyShowPlace(place) {
  if (!place) return;

  // Bay bản đồ đến vị trí địa điểm.
  mapFlyTo(place.lat, place.lon, 17);

  // Mở popup nếu marker đã tồn tại.
  place.marker?.openPopup();

  // Cập nhật trạng thái.
  mapSetViewStatus(`Đang xem: ${place.name}`);

  // Cuộn màn hình đến đúng khung bản đồ.
  const mapElement = document.getElementById("smartbook-map");

  if (mapElement) {
    mapElement.scrollIntoView({
      behavior: "smooth",
      block: "center"
    });
  }
}

/* -------------------------------------------------------
   PLACE DETAILS
   Lấy và hiển thị hồ sơ chi tiết địa điểm.
   ------------------------------------------------------- */

// Đóng hồ sơ chi tiết.
function mapNearbyCloseDetails() {
  const dialog = document.getElementById(
    "map-place-details-dialog"
  );

  if (dialog?.open) {
    dialog.close();
  }

  dialog?.remove();
}


// Tạo một dòng thông tin trong hồ sơ.
function mapNearbyAddDetailRow(container, label, value) {
  if (
    value === null ||
    value === undefined ||
    value === ""
  ) {
    return;
  }

  const row = document.createElement("div");
  row.className = "map-place-detail-row";

  const heading = document.createElement("strong");
  heading.textContent = label;

  const content = document.createElement("p");

  content.textContent =
    typeof value === "object"
      ? JSON.stringify(value)
      : String(value);

  row.append(heading, content);
  container.appendChild(row);
}


// Mở hồ sơ chi tiết của một địa điểm.

async function mapNearbyShowDetails(place) {
  if (!place) return;

  // Mỗi lần chọn địa điểm mới sẽ tạo một mã yêu cầu mới.
  const requestId = ++mapPlaceDetailsRequestId;

  // Kiểm tra mã địa điểm Geoapify.
  if (!place.placeId) {
    mapNearbySetStatus(
      "Địa điểm này chưa có mã tra cứu chi tiết.",
      "warning"
    );
    return;
  }

  // Đóng hộp thoại cũ trước khi mở hộp thoại mới.
  mapNearbyCloseDetails();

  const dialog = document.createElement("dialog");
  dialog.id = "map-place-details-dialog";
  dialog.dataset.placeId = place.placeId;
  dialog.className = "map-place-details-dialog";

  const content = document.createElement("div");
  content.className = "map-place-details-content";

  const title = document.createElement("h2");
  title.textContent = place.name || "Thông tin địa điểm";

  const loading = document.createElement("p");
  loading.textContent = "Đang tải thông tin địa điểm...";

  const closeButton = document.createElement("button");
  closeButton.type = "button";
  closeButton.className = "map-place-details-close";
  closeButton.textContent = "Đóng";
  closeButton.addEventListener("click", mapNearbyCloseDetails);

  content.append(title, loading, closeButton);
  dialog.appendChild(content);
  document.body.appendChild(dialog);

  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) {
      mapNearbyCloseDetails();
    }
  });

  dialog.addEventListener("cancel", () => {
    dialog.remove();
  });

  dialog.showModal();

  try {
    const params = new URLSearchParams({
      id: place.placeId
    });

    // Gọi Worker lấy hồ sơ chi tiết địa điểm.
// Truyền Place ID, tọa độ, tên và địa chỉ để dự phòng khi Place ID lỗi.

const detailsUrl = new URL(
  "https://smartbook-map-api.truongthanh10101971.workers.dev/place-details"
);

if (place.placeId) {
  detailsUrl.searchParams.set("id", place.placeId);
}

if (Number.isFinite(Number(place.lat))) {
  detailsUrl.searchParams.set("lat", String(place.lat));
}

if (Number.isFinite(Number(place.lon))) {
  detailsUrl.searchParams.set("lon", String(place.lon));
}

if (place.name) {
  detailsUrl.searchParams.set("name", place.name);
}

if (place.address) {
  detailsUrl.searchParams.set("address", place.address);
}

const response = await fetch(detailsUrl.toString(), {
  headers: await mapApiHeaders(),
  signal: mapPageAbortController?.signal
});

    const data = await response.json();

    // Bỏ qua phản hồi nếu người dùng đã chọn địa điểm khác.
    if (requestId !== mapPlaceDetailsRequestId) {
      console.log("Bỏ qua phản hồi cũ:", place.name);
      return;
    }

    // Kiểm tra hộp thoại còn tồn tại và đang mở.
    if (!dialog.isConnected || !dialog.open) return;

    if (!response.ok || !data.success || !data.place) {
      throw new Error(
        data.message || "Không lấy được thông tin địa điểm."
      );
    }

    const detail = data.place;

    // LOG ĐỐI CHIẾU: xác định dữ liệu sai ở Worker hay giao diện.
    console.log("SMARTBOOK - ĐỐI CHIẾU CHI TIẾT:", {
      selectedName: place.name,
      returnedName: detail.name,
      selectedPlaceId: place.placeId,
      returnedPlaceId: detail.id,
      provider: data.provider,
      description: detail.description,
      image: detail.image,
      wikipedia: detail.wikipedia,
      address: detail.address
    });

    // Dựng lại nội dung chi tiết.
    content.replaceChildren();

    const heading = document.createElement("h2");
    heading.textContent = detail.name || place.name;
    content.appendChild(heading);

    
    // Hiển thị ảnh nếu có URL hợp lệ.
    if (detail.image) {
      try {
        const imageUrl = new URL(detail.image);

        if (
          imageUrl.protocol === "https:" ||
          imageUrl.protocol === "http:"
        ) {
          const image = document.createElement("img");
          image.src = imageUrl.href;
          image.alt = detail.name || place.name;
          image.loading = "lazy";
          image.className = "map-place-details-image";

          content.appendChild(image);

          // Hiển thị nguồn ảnh và thông tin bản quyền nếu có.
          const attribution = detail.imageAttribution;

          if (attribution && typeof attribution === "object") {
            const hasAttribution =
              attribution.author ||
              attribution.credit ||
              attribution.license;

            if (hasAttribution) {
              const caption = document.createElement("div");
              caption.className = "map-place-image-attribution";

              const parts = [];

              if (attribution.author) {
                parts.push(`Tác giả: ${attribution.author}`);
              } else if (attribution.credit) {
                parts.push(`Nguồn ghi công: ${attribution.credit}`);
              }

              if (attribution.license) {
                parts.push(`Giấy phép: ${attribution.license}`);
              }

              caption.textContent = parts.join(" · ");

              if (attribution.sourceUrl) {
                const sourceLink = document.createElement("a");
                sourceLink.href = attribution.sourceUrl;
                sourceLink.target = "_blank";
                sourceLink.rel = "noopener noreferrer";
                sourceLink.textContent = "Xem nguồn ảnh";

                caption.appendChild(document.createTextNode(" · "));
                caption.appendChild(sourceLink);
              }

              content.appendChild(caption);
            }
          }
        }
      } catch (error) {
        console.warn("URL ảnh không hợp lệ:", detail.image);
      }
    }


    // Hiển thị các thông tin địa điểm.
    const information = document.createElement("div");
    information.className = "map-place-details-information";

    mapNearbyAddDetailRow(
      information, "Địa chỉ", detail.address || place.address
    );

    mapNearbyAddDetailRow(
      information, "Giới thiệu", detail.description
    );

    mapNearbyAddDetailRow(
      information, "Giờ hoạt động", detail.openingHours
    );

    mapNearbyAddDetailRow(
      information, "Điện thoại", detail.phone
    );

    mapNearbyAddDetailRow(
      information, "Đánh giá", detail.rating
    );

    mapNearbyAddDetailRow(
      information, "Số lượt đánh giá", detail.reviewCount
    );

    content.appendChild(information);

    // Website chính thức.
    if (detail.website) {
      try {
        const websiteUrl = new URL(detail.website);

        if (
          websiteUrl.protocol === "https:" ||
          websiteUrl.protocol === "http:"
        ) {
          const website = document.createElement("a");

          website.href = websiteUrl.href;
          website.target = "_blank";
          website.rel = "noopener noreferrer";
          website.textContent = "Truy cập website";
          website.className = "map-place-details-link";

          content.appendChild(website);
        }
      } catch (error) {
        console.warn("Website không hợp lệ:", detail.website);
      }
    }

    // Liên kết Wikipedia.
    if (detail.wikipedia) {
      try {
        const wikiUrl = new URL(detail.wikipedia);

        if (
          wikiUrl.protocol === "https:" ||
          wikiUrl.protocol === "http:"
        ) {
          const wikipedia = document.createElement("a");

          wikipedia.href = wikiUrl.href;
          wikipedia.target = "_blank";
          wikipedia.rel = "noopener noreferrer";
          wikipedia.textContent = "Xem trên Wikipedia";
          wikipedia.className = "map-place-details-link";

          content.appendChild(wikipedia);
        }
      } catch (error) {
        console.warn("Wikipedia URL không hợp lệ:", detail.wikipedia);
      }
    }

    // Nút xem vị trí trên bản đồ.
    const viewButton = document.createElement("button");
    viewButton.type = "button";
    viewButton.textContent = "Xem trên bản đồ";
    
viewButton.addEventListener("click", () => {
  mapNearbyCloseDetails();
  mapNearbyShowPlace(place);
});


    // Nút chọn địa điểm làm điểm đến.
    const routeButton = document.createElement("button");
    routeButton.type = "button";
    routeButton.textContent = "Đến đây";

    routeButton.addEventListener("click", () => {
      mapNearbyCloseDetails();
      mapNearbySetDestination(place);
    });

    const actions = document.createElement("div");
    actions.className = "map-place-details-actions";
    actions.append(viewButton, routeButton);

    content.append(actions, closeButton);

  } catch (error) {
    // Không xử lý lỗi từ một yêu cầu đã cũ.
    if (requestId !== mapPlaceDetailsRequestId) return;

    if (error.name === "AbortError") return;

    console.error("Place details error:", error);

    if (dialog.isConnected && dialog.open) {
      loading.textContent =
        error.message || "Không thể tải thông tin địa điểm.";
    }
  }
}



// Đưa địa điểm vào ô điểm đến để tính đường.
function mapNearbySetDestination(place) {
  if (!place) return;

  const destination = mapGetElement(MAP_SELECTORS.destination);

  if (!destination) return;

  destination.value = place.name;

  destination.dataset.latitude = String(place.lat);
  destination.dataset.longitude = String(place.lon);
  destination.dataset.locationType = "nearby";

  mapFlyTo(place.lat, place.lon, 16);

  mapSetRouteMessage(
    `Đã chọn ${place.name} làm điểm đến. Bạn có thể tính đường đi.`,
    "success"
  );

  mapSetViewStatus("Đã chọn điểm đến từ địa điểm xung quanh");
  destination.focus();
}


// Hiển thị danh sách kết quả tìm kiếm.
function mapNearbyRenderResults(places) {
  const container = mapGetElement(MAP_SELECTORS.nearbyResults);

  if (!container) return;

  container.replaceChildren();

  if (!places.length) {
    const empty = document.createElement("p");
    empty.className = "map-nearby-empty";
    empty.textContent = "Không tìm thấy địa điểm trong phạm vi này.";

    container.appendChild(empty);
    return;
  }

  places.forEach((place) => {
    const item = document.createElement("article");
    item.className = "map-nearby-item";

    const title = document.createElement("strong");
    title.className = "map-nearby-item-name";
    title.textContent = place.name;

    const address = document.createElement("p");
    address.className = "map-nearby-item-address";
    address.textContent = place.address || place.category;

    const distance = document.createElement("span");
    distance.className = "map-nearby-item-distance";
    distance.textContent = mapFormatDistance(place.distance);

    const actions = document.createElement("div");
    actions.className = "map-nearby-item-actions";

    const viewButton = document.createElement("button");
    viewButton.type = "button";
    viewButton.className = "map-nearby-view-button";
    viewButton.textContent = "Xem bản đồ";

    viewButton.addEventListener(
      "click",
      () => mapNearbyShowPlace(place),
      { signal: mapPageAbortController?.signal }
    );

    const routeButton = document.createElement("button");
    routeButton.type = "button";
    routeButton.className = "map-nearby-route-button";
    routeButton.textContent = "Đến đây";

    routeButton.addEventListener(
      "click",
      () => mapNearbySetDestination(place),
      { signal: mapPageAbortController?.signal }
    );

    // Nút thêm hoặc bỏ địa điểm yêu thích.
const favoriteButton = document.createElement("button");

favoriteButton.type = "button";
favoriteButton.className = "map-nearby-favorite-button";
favoriteButton.dataset.placeIndex = String(
  mapNearbyPlaces.indexOf(place)
);

const isSaved = mapIsFavorite(place);

favoriteButton.textContent = isSaved
  ? "♥ Đã lưu"
  : "♡ Yêu thích";

favoriteButton.classList.toggle("active", isSaved);
favoriteButton.setAttribute(
  "aria-pressed",
  isSaved ? "true" : "false"
);

favoriteButton.addEventListener(
  "click",
  () => mapToggleFavorite(place),
  { signal: mapPageAbortController?.signal }
);

// Nút mở hồ sơ chi tiết địa điểm.
const detailButton = document.createElement("button");

detailButton.type = "button";
detailButton.className = "map-nearby-detail-button";
detailButton.textContent = "Chi tiết";

detailButton.disabled = !place.placeId;

detailButton.title = place.placeId
  ? "Xem hồ sơ chi tiết"
  : "Địa điểm chưa có mã tra cứu chi tiết";

detailButton.addEventListener(
  "click",
  () => mapNearbyShowDetails(place),
  { signal: mapPageAbortController?.signal }
);

actions.append(
  viewButton,
  routeButton,
  favoriteButton,
  detailButton
);

    item.append(title, address, distance, actions);
    container.appendChild(item);
  });
}


// Tìm địa điểm xung quanh qua Cloudflare Worker.
async function mapSearchNearbyPlaces() {
  const category = mapNearbySelectedCategory;

  if (!category) {
    mapNearbySetStatus(
      "Bạn hãy chọn một nhóm địa điểm trước nhé.",
      "warning"
    );
    return;
  }

  const button = mapGetElement(MAP_SELECTORS.nearbySearchButton);
  const radiusSelect = mapGetElement(MAP_SELECTORS.nearbyRadius);

  const radius = Number(radiusSelect?.value || 3000);

  let center;

  try {
    center = mapNearbyGetCenter();
  } catch (error) {
    mapNearbySetStatus(error.message, "error");
    return;
  }

  const originalHTML = button?.innerHTML;

  if (button) {
    button.disabled = true;
    button.textContent = "Đang tìm địa điểm...";
  }

  mapNearbySetStatus(
    "Đang khám phá các địa điểm quanh khu vực bản đồ..."
  );

  try {
    const params = new URLSearchParams({
      lat: String(center.lat),
      lon: String(center.lon),
      radius: String(radius),
      category
    });

    const response = await fetch(
      `https://smartbook-map-api.truongthanh10101971.workers.dev/nearby?${params}`,
      {
        headers: await mapApiHeaders(),
        signal: mapPageAbortController?.signal
      }
    );

    const data = await response.json();

    if (!response.ok || !data.success) {
      throw new Error(
        data.message || `Dịch vụ tìm địa điểm lỗi (${response.status}).`
      );
    }

    const places = (data.places || [])
      .map((place) => ({
        ...place,
        distance: mapNearbyCalculateDistance(
          center.lat,
          center.lon,
          place.lat,
          place.lon
        )
      }))
      .sort((a, b) => a.distance - b.distance);

    mapNearbyPlaces = places;

    mapNearbyDrawPlaces(places);
    mapNearbyRenderResults(places);

    mapNearbySetStatus(
      places.length
        ? `Tìm thấy ${places.length} địa điểm trong phạm vi ${radius / 1000} km.`
        : "Không tìm thấy địa điểm phù hợp. Bạn thử tăng bán kính tìm kiếm nhé.",
      places.length ? "success" : "info"
    );

    mapSetViewStatus(
      `Đã tìm thấy ${places.length} địa điểm xung quanh`
    );

  } catch (error) {
    if (error.name === "AbortError") return;

    console.error("Smartbook nearby error:", error);

    mapNearbySetStatus(
      error.message || "Không thể tìm địa điểm xung quanh.",
      "error"
    );

  } finally {
    if (button) {
      button.disabled = false;
      button.innerHTML = originalHTML || "⌕ Tìm quanh đây";
    }
  }
}


// Xóa kết quả khám phá xung quanh.
function mapNearbyClear() {
  mapNearbyPlaces = [];

  mapNearbyLayer?.clearLayers();

  const results = mapGetElement(MAP_SELECTORS.nearbyResults);

  results?.replaceChildren();

  mapNearbySetStatus(
    "Chọn một nhóm địa điểm để bắt đầu khám phá."
  );
}

/* =========================================================
   FAVORITES & SEARCH HISTORY
   Quản lý địa điểm yêu thích và lịch sử tìm kiếm.
   Lưu dữ liệu bằng localStorage.
   ========================================================= */

// Đọc dữ liệu JSON an toàn từ localStorage.
function mapStorageRead(key) {
  try {
    const data = JSON.parse(localStorage.getItem(key) || "[]");
    return Array.isArray(data) ? data : [];
  } catch (error) {
    console.warn("Smartbook Map storage error:", error);
    return [];
  }
}

// Ghi dữ liệu vào localStorage.
function mapStorageWrite(key, data) {
  try {
    localStorage.setItem(key, JSON.stringify(data));
    return true;
  } catch (error) {
    console.error("Không thể lưu dữ liệu bản đồ:", error);
    mapSetRouteMessage(
      "Không thể lưu dữ liệu trên trình duyệt này.",
      "warning"
    );
    return false;
  }
}

// Tạo mã nhận diện địa điểm dựa trên tên và tọa độ.
function mapSavedPlaceId(place) {
  const name = String(place.name || "").trim().toLowerCase();
  const lat = Number.isFinite(Number(place.lat))
    ? Number(place.lat).toFixed(5)
    : "";
  const lon = Number.isFinite(Number(place.lon))
    ? Number(place.lon).toFixed(5)
    : "";

  return `${name}|${lat}|${lon}`;
}

// Ghi địa điểm vào lịch sử, tránh trùng mục liên tiếp.
function mapAddSearchHistory(place) {
  if (!place?.name) return;

  const item = {
    id: mapSavedPlaceId(place),
    name: String(place.name),
    address: String(place.address || ""),
    lat: Number.isFinite(Number(place.lat)) ? Number(place.lat) : null,
    lon: Number.isFinite(Number(place.lon)) ? Number(place.lon) : null,
    source: place.source || "search",
    savedAt: Date.now()
  };

  let history = mapStorageRead(MAP_HISTORY_STORAGE_KEY);

  history = history.filter(entry => entry.id !== item.id);
  history.unshift(item);
  history = history.slice(0, MAP_HISTORY_LIMIT);

  mapStorageWrite(MAP_HISTORY_STORAGE_KEY, history);
  mapRenderSearchHistory();
}

// Kiểm tra địa điểm đã được yêu thích hay chưa.
function mapIsFavorite(place) {
  const id = mapSavedPlaceId(place);

  return mapStorageRead(MAP_FAVORITES_STORAGE_KEY)
    .some(item => item.id === id);
}

// Thêm hoặc bỏ địa điểm khỏi danh sách yêu thích.
function mapToggleFavorite(place) {
  if (!place?.name) return;

  let favorites = mapStorageRead(MAP_FAVORITES_STORAGE_KEY);
  const id = mapSavedPlaceId(place);
  const exists = favorites.some(item => item.id === id);

  if (exists) {
    favorites = favorites.filter(item => item.id !== id);

    mapSetRouteMessage(
      `Đã bỏ ${place.name} khỏi địa điểm yêu thích.`,
      "info"
    );
  } else {
    favorites.unshift({
      id,
      name: String(place.name),
      address: String(place.address || ""),
      category: String(place.category || ""),
      lat: Number(place.lat),
      lon: Number(place.lon),
      savedAt: Date.now()
    });

    mapSetRouteMessage(
      `Đã lưu ${place.name} vào địa điểm yêu thích.`,
      "success"
    );
  }

  mapStorageWrite(MAP_FAVORITES_STORAGE_KEY, favorites);
  mapRenderFavorites();

  // Cập nhật lại nhãn nút lưu trong kết quả tìm kiếm.
  mapRenderNearbyFavoriteButtons();
}

// Tạo nút thao tác cho danh sách đã lưu.
function mapCreateSavedButton(label, className, callback) {
  const button = document.createElement("button");

  button.type = "button";
  button.className = className;
  button.textContent = label;

  button.addEventListener(
    "click",
    callback,
    { signal: mapPageAbortController?.signal }
  );

  return button;
}

// Dùng một địa điểm đã lưu làm điểm đến.
function mapUseSavedPlace(place) {
  if (!place) return;

  const destination = mapGetElement(MAP_SELECTORS.destination);

  if (!destination) return;

  destination.value = place.name;

  if (
    Number.isFinite(Number(place.lat)) &&
    Number.isFinite(Number(place.lon))
  ) {
    destination.dataset.latitude = String(place.lat);
    destination.dataset.longitude = String(place.lon);
    destination.dataset.locationType = "nearby";

    mapFlyTo(place.lat, place.lon, 16);
  } else {
    delete destination.dataset.latitude;
    delete destination.dataset.longitude;
    delete destination.dataset.locationType;
  }

  mapAddSearchHistory({
    ...place,
    source: "saved"
  });

  mapSetRouteMessage(
    `Đã chọn ${place.name} làm điểm đến.`,
    "success"
  );

  destination.focus();
}

// Vẽ danh sách địa điểm yêu thích.
function mapRenderFavorites() {
  const container = mapGetElement(MAP_SELECTORS.favoritesList);

  if (!container) return;

  container.replaceChildren();

  const favorites = mapStorageRead(MAP_FAVORITES_STORAGE_KEY);

  if (!favorites.length) {
    const empty = document.createElement("p");
    empty.className = "map-saved-empty";
    empty.textContent = "Chưa có địa điểm yêu thích.";

    container.appendChild(empty);
    return;
  }

  favorites.forEach(place => {
    const item = document.createElement("article");
    item.className = "map-saved-item";

    const info = document.createElement("div");
    info.className = "map-saved-info";

    const name = document.createElement("strong");
    name.textContent = place.name;

    const address = document.createElement("p");
    address.textContent = place.address || place.category || "Địa điểm đã lưu";

    info.append(name, address);

    const actions = document.createElement("div");
    actions.className = "map-saved-actions";

    actions.append(
      mapCreateSavedButton(
        "Xem",
        "map-saved-view-button",
        () => {
          if (
            Number.isFinite(Number(place.lat)) &&
            Number.isFinite(Number(place.lon))
          ) {
            mapFlyTo(place.lat, place.lon, 17);
          }

          mapSetViewStatus(`Đang xem: ${place.name}`);
        }
      ),
      mapCreateSavedButton(
        "Đến đây",
        "map-saved-route-button",
        () => mapUseSavedPlace(place)
      ),
      mapCreateSavedButton(
        "Bỏ lưu",
        "map-saved-remove-button",
        () => mapToggleFavorite(place)
      )
    );

    item.append(info, actions);
    container.appendChild(item);
  });
}

// Vẽ lịch sử tìm kiếm.
function mapRenderSearchHistory() {
  const container = mapGetElement(MAP_SELECTORS.historyList);

  if (!container) return;

  container.replaceChildren();

  const history = mapStorageRead(MAP_HISTORY_STORAGE_KEY);

  if (!history.length) {
    const empty = document.createElement("p");
    empty.className = "map-saved-empty";
    empty.textContent = "Chưa có lịch sử tìm kiếm.";

    container.appendChild(empty);
    return;
  }

  history.forEach(place => {
    const item = document.createElement("article");
    item.className = "map-saved-item";

    const info = document.createElement("div");
    info.className = "map-saved-info";

    const name = document.createElement("strong");
    name.textContent = place.name;

    const address = document.createElement("p");
    address.textContent = place.address || "Địa điểm đã tìm";

    info.append(name, address);

    const actions = document.createElement("div");
    actions.className = "map-saved-actions";

    actions.append(
      mapCreateSavedButton(
        "Chọn",
        "map-saved-route-button",
        () => mapUseSavedPlace(place)
      ),
      mapCreateSavedButton(
        "×",
        "map-saved-remove-button",
        () => {
          const updated = mapStorageRead(MAP_HISTORY_STORAGE_KEY)
            .filter(entry => entry.id !== place.id);

          mapStorageWrite(MAP_HISTORY_STORAGE_KEY, updated);
          mapRenderSearchHistory();
        }
      )
    );

    item.append(info, actions);
    container.appendChild(item);
  });
}

// Cập nhật trạng thái các nút yêu thích trong kết quả quanh đây.
function mapRenderNearbyFavoriteButtons() {
  const container = mapGetElement(MAP_SELECTORS.nearbyResults);

  if (!container) return;

  container.querySelectorAll(".map-nearby-favorite-button")
    .forEach(button => {
      const index = Number(button.dataset.placeIndex);
      const place = mapNearbyPlaces[index];

      if (!place) return;

      const saved = mapIsFavorite(place);

      button.textContent = saved ? "♥ Đã lưu" : "♡ Yêu thích";
      button.classList.toggle("active", saved);
      button.setAttribute("aria-pressed", saved ? "true" : "false");
    });
}

// Xóa toàn bộ lịch sử tìm kiếm.
function mapClearSearchHistory() {
  mapStorageWrite(MAP_HISTORY_STORAGE_KEY, []);
  mapRenderSearchHistory();

  mapSetRouteMessage(
    "Đã xóa lịch sử tìm kiếm.",
    "success"
  );
}

// Khởi tạo và hiển thị dữ liệu đã lưu.
function mapInitializeSavedPlaces() {
  mapRenderFavorites();
  mapRenderSearchHistory();
}

/* =========================================================
   3. SEARCH PLACES - DEMO DATA
   ========================================================= */


// =========================================================
// TÌM ĐỊA ĐIỂM GỢI Ý BẰNG GEOCODING API
// =========================================================

async function mapRenderSearchResults(query) {
  const results = mapGetElement(MAP_SELECTORS.searchResults);
  if (!results) return;

  // Mỗi lần nhập mới sẽ hủy timer của lần nhập trước.
  clearTimeout(mapSearchDebounceTimer);

  const keyword = String(query || "").trim();

  // Không có nội dung thì đóng danh sách gợi ý.
  if (!keyword) {
    mapSearchRequestId++;
    results.replaceChildren();
    results.hidden = true;
    return;
  }

  // Tạo mã yêu cầu mới để phân biệt các lần tìm kiếm.
  const requestId = ++mapSearchRequestId;

  // Hiển thị trạng thái đang tìm kiếm.
  results.replaceChildren();

  const loading = document.createElement("div");
  loading.className = "map-search-status";
  loading.textContent = "Đang tìm địa điểm...";
  results.appendChild(loading);

  results.hidden = false;

  // Chờ người dùng ngừng nhập 450ms mới gọi API.
  mapSearchDebounceTimer = setTimeout(async () => {
    try {
      // Dùng chính Worker geocoding hiện tại.
      await mapWaitForGeocodeSlot();

      // Nếu đã có yêu cầu mới hơn thì bỏ qua.
      if (requestId !== mapSearchRequestId) return;

      const params = new URLSearchParams({
        q: keyword
      });

      const response = await fetch(
        `https://smartbook-map-api.truongthanh10101971.workers.dev/geocode?${params}`,
        {
          headers: await mapApiHeaders(),
          signal: mapPageAbortController?.signal
        }
      );

      if (!response.ok) {
        throw new Error(
          `Dịch vụ tìm địa chỉ phản hồi lỗi (${response.status}).`
        );
      }

      const places = await response.json();

      // Không hiển thị kết quả của lần tìm kiếm cũ.
      if (requestId !== mapSearchRequestId) return;

      results.replaceChildren();

      if (!Array.isArray(places) || places.length === 0) {
        const empty = document.createElement("div");
        empty.className = "map-search-status";
        empty.textContent = "Không tìm thấy địa điểm phù hợp.";
        results.appendChild(empty);
        results.hidden = false;
        return;
      }

      // Chỉ hiển thị tối đa 7 gợi ý.
      places.slice(0, 7).forEach((place) => {
        const lat = Number(place.lat);
        const lon = Number(place.lon);

        if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
          return;
        }

        const name = place.display_name || keyword;

        const button = document.createElement("button");
        button.type = "button";
        button.className = "map-search-result";
        button.setAttribute("role", "option");

        // Tên và địa chỉ được hiển thị riêng.
        const title = document.createElement("strong");
        title.textContent = place.name || name.split(",")[0];

        const address = document.createElement("small");
        address.textContent = name;

        button.append(title, address);

        button.addEventListener("click", () => {
          mapSelectSearchPlace({
            name,
            lat,
            lon
          });
        });

        results.appendChild(button);
      });

      // Không có kết quả tọa độ hợp lệ.
      if (!results.children.length) {
        const empty = document.createElement("div");
        empty.className = "map-search-status";
        empty.textContent = "Không tìm thấy tọa độ hợp lệ.";
        results.appendChild(empty);
      }

      results.hidden = false;

    } catch (error) {
      // Không hiển thị lỗi của yêu cầu đã cũ.
      if (requestId !== mapSearchRequestId) return;

      if (error.name === "AbortError") return;

      console.error("Lỗi tìm địa điểm:", error);

      results.replaceChildren();

      const errorMessage = document.createElement("div");
      errorMessage.className = "map-search-status";
      errorMessage.textContent =
        error.message || "Không thể tìm địa điểm lúc này.";

      results.appendChild(errorMessage);
      results.hidden = false;
    }
  }, 450);
}

// =========================================================
// CHỌN ĐỊA ĐIỂM TỪ DANH SÁCH GỢI Ý
// =========================================================

function mapSelectSearchPlace(place) {
  const searchInput = mapGetElement(MAP_SELECTORS.searchInput);
  const destination = mapGetElement(MAP_SELECTORS.destination);

  // Hỗ trợ cả dữ liệu dạng object và chuỗi cũ.
  const isObject = typeof place === "object" && place !== null;

  const name = isObject
    ? String(place.name || place.display_name || "").trim()
    : String(place || "").trim();

  const lat = isObject ? Number(place.lat) : NaN;
  const lon = isObject ? Number(place.lon) : NaN;

  if (!name) return;

  if (searchInput) {
    searchInput.value = name;
  }

  if (destination) {
    destination.value = name;

    // Lưu tọa độ nếu kết quả tìm kiếm có tọa độ hợp lệ.
    if (Number.isFinite(lat) && Number.isFinite(lon)) {
      destination.dataset.latitude = String(lat);
      destination.dataset.longitude = String(lon);
    } else {
      delete destination.dataset.latitude;
      delete destination.dataset.longitude;
    }
  }

  // Hủy yêu cầu tìm kiếm đang chờ và đóng danh sách.
  clearTimeout(mapSearchDebounceTimer);
  mapSearchRequestId++;

  mapClearSearchResults();

  mapSetRouteMessage(
    "Đã chọn địa điểm làm điểm đến. Anh nhập điểm xuất phát để lập lộ trình.",
    "success"
  );

  mapSetViewStatus("Đã chọn điểm đến");

  destination?.focus();
}

/* =========================================================
   4. CLEAR SEARCH
   ========================================================= */

function mapUpdateSearchClearButton() {
  const input = mapGetElement(MAP_SELECTORS.searchInput);
  const clearButton = mapGetElement(MAP_SELECTORS.searchClear);

  if (!input || !clearButton) return;

  clearButton.hidden = !input.value.trim();
}

function mapClearSearch() {
  const input = mapGetElement(MAP_SELECTORS.searchInput);

  if (input) {
    input.value = "";
    input.focus();
  }

  mapUpdateSearchClearButton();
  mapClearSearchResults();
}

/* =========================================================
   BẬT / TẮT GPS
   GPS độc lập với chức năng chia sẻ vị trí.
   ========================================================= */
function mapToggleGps() {
  // GPS đang bật thì tắt.
  if (mapGpsEnabled) {
    mapGpsEnabled = false;
    mapLastGpsPosition = null;

    // Xóa dấu vị trí trên bản đồ.
    mapGpsLayer?.clearLayers();

    // Chỉ xóa điểm xuất phát nếu nó được lấy từ GPS.
    const origin = mapGetElement(MAP_SELECTORS.origin);

    if (origin?.dataset.locationType === "gps") {
      origin.value = "";
      delete origin.dataset.latitude;
      delete origin.dataset.longitude;
      delete origin.dataset.locationType;

      origin.dispatchEvent(
        new Event("change", { bubbles: true })
      );
    }

    mapSetGpsButtonState(false);
    mapSetLocationStatus("GPS đã tắt.");
    mapSetViewStatus("Định vị GPS đã tắt");

    return;
  }

  // GPS đang tắt thì lấy vị trí để bật.
  mapGetCurrentLocation();
}

/* =========================================================
   5. CURRENT LOCATION
   ========================================================= */

function mapGetCurrentLocation() {
  const origin = mapGetElement(MAP_SELECTORS.origin);

  if (!origin) return;

  if (!navigator.geolocation) {
    mapSetLocationStatus(
      "Trình duyệt không hỗ trợ xác định vị trí."
    );

    mapSetRouteMessage(
      "Thiết bị hoặc trình duyệt không hỗ trợ định vị GPS.",
      "warning"
    );

    return;
  }

  mapSetLocationStatus("Đang xác định vị trí...");
  mapSetViewStatus("Đang lấy vị trí GPS...");
  mapSetGpsButtonState(false);

  const locateButtons = [
    mapGetElement(MAP_SELECTORS.locateButton),
    mapGetElement(MAP_SELECTORS.useCurrentLocation)
  ].filter(Boolean);

  locateButtons.forEach((button) => {
    button.disabled = true;
    button.dataset.originalOpacity = button.style.opacity;
    button.style.opacity = "0.55";
  });

  navigator.geolocation.getCurrentPosition(
    (position) => {
      const latitude = position.coords.latitude;
      const longitude = position.coords.longitude;
// Lưu trạng thái GPS trong bộ nhớ module.
mapGpsEnabled = true;
mapLastGpsPosition = {
  lat: latitude,
  lon: longitude
};

// Hiển thị vị trí GPS trên bản đồ.
mapShowCurrentLocation(latitude, longitude);
mapSetGpsButtonState(true);

      origin.value =
        `${latitude.toFixed(6)}, ${longitude.toFixed(6)}`;

      origin.dataset.latitude = String(latitude);
      origin.dataset.longitude = String(longitude);
      origin.dataset.locationType = "gps";

      mapSetLocationStatus(
        `Đã lấy tọa độ: ${latitude.toFixed(5)}, ${longitude.toFixed(5)}`
      );

      mapSetViewStatus("Đã xác định vị trí hiện tại");

      mapSetRouteMessage(
        "Đã lấy vị trí GPS làm điểm xuất phát. Anh nhập điểm đến để tiếp tục.",
        "success"
      );

      origin.dispatchEvent(
  new Event("change", { bubbles: true })
);
mapRestoreLocateButtons();
// Đặt trạng thái GPS bật sau khi khôi phục nút.
mapSetGpsButtonState(true);
    },
    (error) => {
      let message = "Không thể xác định vị trí hiện tại.";

      switch (error.code) {
        case error.PERMISSION_DENIED:
          message =
            "Anh chưa cấp quyền vị trí. Hãy cho phép trình duyệt truy cập vị trí.";
          break;

        case error.POSITION_UNAVAILABLE:
          message =
            "Thiết bị chưa xác định được vị trí. Anh thử lại sau nhé.";
          break;

        case error.TIMEOUT:
          message =
            "Yêu cầu định vị đã hết thời gian chờ. Bạn thử lại nhé.";
          break;
      }

      mapSetLocationStatus(message);
      mapSetViewStatus("Chưa xác định được vị trí");
      mapSetRouteMessage(message, "warning");
	mapGpsEnabled = false;
	mapLastGpsPosition = null;
	mapSetGpsButtonState(false);
      mapRestoreLocateButtons();
    },
    {
      enableHighAccuracy: true,
      timeout: 15000,
      maximumAge: 30000
    }
  );
}


/* Cập nhật màu sắc trạng thái GPS trên các nút định vị. */
function mapSetGpsButtonState(isActive) {
  const buttons = [
    mapGetElement(MAP_SELECTORS.locateButton),
    mapGetElement(MAP_SELECTORS.useCurrentLocation)
  ].filter(Boolean);

  buttons.forEach((button) => {
    button.classList.remove(
      "map-gps-active",
      "map-gps-inactive"
    );

    button.classList.add(
      isActive ? "map-gps-active" : "map-gps-inactive"
    );

    button.setAttribute("aria-pressed", String(isActive));

    button.title = isActive
      ? "GPS đang bật – đã xác định vị trí hiện tại"
      : "GPS chưa được kích hoạt";
  });
}


function mapRestoreLocateButtons() {
  const locateButtons = [
    mapGetElement(MAP_SELECTORS.locateButton),
    mapGetElement(MAP_SELECTORS.useCurrentLocation)
  ].filter(Boolean);

  locateButtons.forEach((button) => {
    button.disabled = false;
    button.style.opacity =
      button.dataset.originalOpacity || "";
    delete button.dataset.originalOpacity;
  });
}

/* =========================================================
   6. SWAP ORIGIN / DESTINATION
   ========================================================= */

function mapSwapRoute() {
  const origin = mapGetElement(MAP_SELECTORS.origin);
  const destination = mapGetElement(MAP_SELECTORS.destination);

  if (!origin || !destination) return;

  const originValue = origin.value;
  const destinationValue = destination.value;

  const originLatitude = origin.dataset.latitude;
  const originLongitude = origin.dataset.longitude;
  const originLocationType = origin.dataset.locationType;

  const destinationLatitude = destination.dataset.latitude;
  const destinationLongitude = destination.dataset.longitude;
  const destinationLocationType = destination.dataset.locationType;

  origin.value = destinationValue;
  destination.value = originValue;

  mapSetCoordinateData(
    origin,
    destinationLatitude,
    destinationLongitude,
    destinationLocationType
  );

  mapSetCoordinateData(
    destination,
    originLatitude,
    originLongitude,
    originLocationType
  );

  mapSetRouteMessage(
    "Đã đổi vị trí điểm xuất phát và điểm đến.",
    "success"
  );

  mapSetViewStatus("Đã đổi lộ trình");
}

function mapSetCoordinateData(
  input,
  latitude,
  longitude,
  locationType
) {
  delete input.dataset.latitude;
  delete input.dataset.longitude;
  delete input.dataset.locationType;

  if (latitude !== undefined && latitude !== "") {
    input.dataset.latitude = latitude;
  }

  if (longitude !== undefined && longitude !== "") {
    input.dataset.longitude = longitude;
  }

  if (locationType) {
    input.dataset.locationType = locationType;
  }
}

/* =========================================================
   7. VALIDATE ROUTE
   ========================================================= */

function mapValidateRoute() {
  const origin = mapGetElement(MAP_SELECTORS.origin);
  const destination = mapGetElement(MAP_SELECTORS.destination);

  const originValue = origin?.value.trim() || "";
  const destinationValue = destination?.value.trim() || "";

  if (!originValue && !destinationValue) {
    mapSetRouteMessage(
      "Anh nhập điểm xuất phát và điểm đến trước nhé.",
      "warning"
    );

    origin?.focus();
    return false;
  }

  if (!originValue) {
    mapSetRouteMessage(
      "Anh nhập điểm xuất phát hoặc chọn vị trí hiện tại nhé.",
      "warning"
    );

    origin?.focus();
    return false;
  }

  if (!destinationValue) {
    mapSetRouteMessage(
      "Anh nhập địa điểm muốn đến nhé.",
      "warning"
    );

    destination?.focus();
    return false;
  }

  const sameText =
    originValue.toLowerCase() === destinationValue.toLowerCase();

  const sameCoordinates =
    origin.dataset.latitude &&
    destination.dataset.latitude &&
    origin.dataset.longitude &&
    destination.dataset.longitude &&
    origin.dataset.latitude === destination.dataset.latitude &&
    origin.dataset.longitude === destination.dataset.longitude;

  if (sameText || sameCoordinates) {
    mapSetRouteMessage(
      "Điểm xuất phát và điểm đến không được trùng nhau.",
      "warning"
    );

    destination.focus();
    return false;
  }

  return true;
}

/* =========================================================
   8. CALCULATE ROUTE - WAITING FOR ROUTING API
   ========================================================= */
// =======================================================
// TÍNH LỘ TRÌNH QUA NHIỀU ĐIỂM
// =======================================================

async function mapCalculateRoute() {
  if (!mapValidateRoute()) return;

  const originInput = mapGetElement(MAP_SELECTORS.origin);
  const destinationInput = mapGetElement(MAP_SELECTORS.destination);
  const calculateButton = mapGetElement(
    MAP_SELECTORS.calculateRoute
  );

  const routeMode =
    mapGetElement("#map-route-mode")?.value || "driving";

  if (!originInput || !destinationInput) return;

  const originalButtonHTML = calculateButton?.innerHTML;

  if (calculateButton) {
    calculateButton.disabled = true;
    calculateButton.textContent = "Đang tính đường đi...";
  }

  mapSetVisible(MAP_SELECTORS.routeSummary, false);
  mapSetRouteMessage("Đang xác định tọa độ các điểm trên hành trình...");
  mapSetViewStatus("Đang tính đường đi");

  try {
    // 1. Xác định điểm xuất phát.
    const origin = await mapResolveLocation(originInput);

    // 2. Lấy danh sách điểm dừng trung gian.
    const stopInputs = Array.from(
      document.querySelectorAll(
        "#map-route-stops .map-route-stop-input"
      )
    );

    const stops = [];

    for (let index = 0; index < stopInputs.length; index++) {
      const input = stopInputs[index];

      if (!input.value.trim()) {
        throw new Error(
          `Anh vui lòng nhập địa chỉ cho điểm dừng ${index + 1}.`
        );
      }

      let point;

      // Ưu tiên tọa độ đã chọn từ danh sách gợi ý.
      const savedLat = Number(input.dataset.latitude);
      const savedLon = Number(input.dataset.longitude);

      if (
        input.dataset.latitude !== undefined &&
        input.dataset.longitude !== undefined &&
        Number.isFinite(savedLat) &&
        Number.isFinite(savedLon)
      ) {
        point = {
          lat: savedLat,
          lon: savedLon,
          name: input.value.trim()
        };
      } else {
        // Nếu người dùng tự gõ địa chỉ thì tìm tọa độ.
        point = await mapResolveLocation(input);
      }

      stops.push(point);
    }

    // 3. Xác định điểm đến.
    const destination = await mapResolveLocation(destinationInput);

    // 4. Tập hợp toàn bộ các điểm theo đúng thứ tự.
    const routePoints = [
      origin,
      ...stops,
      destination
    ];

    // 5. Kiểm tra tọa độ hợp lệ và các điểm trùng nhau.
    for (let i = 0; i < routePoints.length; i++) {
      const point = routePoints[i];

      if (
        !Number.isFinite(Number(point.lat)) ||
        !Number.isFinite(Number(point.lon)) ||
        Math.abs(Number(point.lat)) > 90 ||
        Math.abs(Number(point.lon)) > 180
      ) {
        throw new Error(
          `Tọa độ tại điểm thứ ${i + 1} không hợp lệ.`
        );
      }

      for (let j = 0; j < i; j++) {
        const previous = routePoints[j];

        const samePoint =
          Math.abs(point.lat - previous.lat) < 0.000001 &&
          Math.abs(point.lon - previous.lon) < 0.000001;

        if (samePoint) {
          throw new Error(
            `Điểm thứ ${i + 1} trùng với một địa điểm đã chọn.`
          );
        }
      }
    }

    mapSetRouteMessage(
      `Đang tính tuyến qua ${stops.length} điểm dừng...`
    );

    // 6. Tính toàn bộ hành trình.
    const route = await mapFetchRoute(
      routePoints,
      routeMode
    );
// Cập nhật các bước hướng dẫn cho chức năng dẫn đường.
mapNavigationSetRoute(route, routePoints, routeMode);

    // 7. Chỉ lưu lịch sử sau khi tính đường thành công.
    mapAddSearchHistory({
      name: destinationInput.value.trim(),
      lat: destination.lat,
      lon: destination.lon,
      source: "route"
    });

    // 8. Hiển thị tổng khoảng cách.
    mapSetText(
      MAP_SELECTORS.routeDistance,
      mapFormatDistance(route.distance)
    );

    // 9. Hiển thị tổng thời gian.
    mapSetText(
      MAP_SELECTORS.routeDuration,
      mapFormatDuration(route.duration)
    );

    // 10. Hiển thị điểm đến và số điểm dừng.
    const destinationLabel =
      destinationInput.value.trim();

    mapSetText(
      MAP_SELECTORS.routeDestinationLabel,
      stops.length
        ? `${destinationLabel} · ${stops.length} điểm dừng`
        : destinationLabel
    );

    mapSetVisible(MAP_SELECTORS.routeSummary, true);

    const modeLabels = {
      driving: "ô tô",
      walk: "đi bộ",
      motorcycle: "xe máy"
    };

    mapSetRouteMessage(
      `Đã tính xong lộ trình ${modeLabels[routeMode]}. ` +
      `Hành trình gồm ${stops.length + 2} địa điểm. ` +
      "Thời gian là dự kiến theo dữ liệu tuyến đường.",
      "success"
    );

    mapSetViewStatus("Đã tìm thấy tuyến đường");

    // 11. Lưu và vẽ hình học toàn bộ tuyến đường.
    window.smartbookMapRouteGeometry =
      route.geometry || null;

    mapDrawRoute(
  route.geometry,
  origin,
  destination,
  stops
);

  } catch (error) {
    if (error.name === "AbortError") return;

    console.error("Lỗi tính đường đi:", error);

    mapSetRouteMessage(
      error.message ||
      "Không thể tính đường đi. Vui lòng thử lại.",
      "error"
    );

    mapSetViewStatus("Không thể tính đường đi");

  } finally {
    if (calculateButton) {
      calculateButton.disabled = false;
      calculateButton.innerHTML =
        originalButtonHTML || "⇢ Tính đường đi";
    }
  }
}




/* =========================================================
   GEOCODING + ROUTING
   Nominatim: địa chỉ -> tọa độ
   OSRM: tọa độ -> khoảng cách và thời gian
========================================================= */

let mapLastGeocodeAt = 0;

// Chờ để không gửi quá 1 yêu cầu/giây đến Nominatim.
async function mapWaitForGeocodeSlot() {
  const elapsed = Date.now() - mapLastGeocodeAt;
  const waitTime = Math.max(0, 1100 - elapsed);

  if (waitTime > 0) {
    await new Promise(resolve => setTimeout(resolve, waitTime));
  }

  mapLastGeocodeAt = Date.now();
}

// Lấy tọa độ đã lưu từ GPS hoặc chuỗi tọa độ.
function mapGetStoredCoordinates(input) {
  if (!input) return null;

  const latitude = Number(input.dataset.latitude);
  const longitude = Number(input.dataset.longitude);

  if (
  ["gps", "geocoded", "nearby"].includes(
    input.dataset.locationType
  ) &&
  Number.isFinite(latitude) &&
  Number.isFinite(longitude) &&
  latitude >= -90 && latitude <= 90 &&
  longitude >= -180 && longitude <= 180
) {
  return { lat: latitude, lon: longitude };
}

  // Hỗ trợ nhập trực tiếp: vĩ độ, kinh độ.
  const match = input.value.trim().match(
    /^(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)$/
  );

  if (match) {
    const lat = Number(match[1]);
    const lon = Number(match[2]);

    if (
      Number.isFinite(lat) &&
      Number.isFinite(lon) &&
      lat >= -90 && lat <= 90 &&
      lon >= -180 && lon <= 180
    ) {
      return { lat, lon };
    }
  }

  return null;
}

// Chuyển địa chỉ thành tọa độ bằng Nominatim.

/* =========================================================
   GEOCODING QUA SMARTBOOK MAP API
   Chuyển địa chỉ thành tọa độ latitude / longitude
   ========================================================= */
async function mapGeocodeAddress(address) {
  const query = String(address || "").trim();

  if (!query) {
    throw new Error("Vui lòng nhập địa chỉ cần tìm.");
  }

  await mapWaitForGeocodeSlot();

  const params = new URLSearchParams({
    q: query
  });

  const response = await fetch(
    `https://smartbook-map-api.truongthanh10101971.workers.dev/geocode?${params}`,
    {
      headers: await mapApiHeaders(),
      signal: mapPageAbortController?.signal
    }
  );

  if (!response.ok) {
    let errorMessage = `Dịch vụ tìm địa chỉ phản hồi lỗi (${response.status}).`;

    try {
      const errorData = await response.json();

      if (errorData.message) {
        errorMessage = errorData.message;
      }
    } catch (_) {
      // Giữ thông báo lỗi mặc định.
    }

    throw new Error(errorMessage);
  }

  const results = await response.json();

  if (!Array.isArray(results) || results.length === 0) {
    throw new Error(`Không tìm thấy địa điểm: ${query}`);
  }

  const place = results[0];

  const lat = Number(place.lat);
  const lon = Number(place.lon);

  if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
    throw new Error("Địa điểm trả về không có tọa độ hợp lệ.");
  }

  return {
    lat,
    lon,
    name: place.display_name || query
  };
}


// Lấy tọa độ của một ô nhập địa điểm.
async function mapResolveLocation(input) {
  const stored = mapGetStoredCoordinates(input);

  if (stored) return stored;

  const result = await mapGeocodeAddress(input.value);

  // Lưu tọa độ để lần tính tiếp theo không phải tìm lại.
  input.dataset.latitude = String(result.lat);
  input.dataset.longitude = String(result.lon);
  input.dataset.locationType = "geocoded";

  return result;
}

// Định dạng khoảng cách.
function mapFormatDistance(meters) {
  if (meters < 1000) {
    return `${Math.round(meters)} m`;
  }

  return `${(meters / 1000).toFixed(1)} km`;
}

// Định dạng thời gian.
function mapFormatDuration(seconds) {
  const totalMinutes = Math.max(1, Math.round(seconds / 60));

  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;

  if (hours === 0) {
    return `${totalMinutes} phút`;
  }

  if (minutes === 0) {
    return `${hours} giờ`;
  }

  return `${hours} giờ ${minutes} phút`;
}

// Gọi OSRM để tính đường đi.
// =========================================================
// TÍNH TUYẾN ĐƯỜNG THEO PHƯƠNG TIỆN
// Ô tô: OSRM
// Đi bộ, xe máy: Geoapify thông qua Worker
// =========================================================


// =======================================================
// GỌI DỊCH VỤ ĐỊNH TUYẾN NHIỀU ĐIỂM
// =======================================================

async function mapFetchRoute(points, mode = "driving") {
  if (!Array.isArray(points) || points.length < 2) {
    throw new Error("Hành trình cần ít nhất hai địa điểm.");
  }

  if (points.length > 10) {
    throw new Error(
      "Hành trình chỉ hỗ trợ tối đa 8 điểm dừng trung gian."
    );
  }

  // Chuẩn hóa tọa độ.
  const validPoints = points.map((point) => ({
    lat: Number(point.lat),
    lon: Number(point.lon)
  }));

  // Ô TÔ: sử dụng OSRM như trước, hỗ trợ nhiều tọa độ.
  if (mode === "driving") {
    const coordinates = validPoints
      .map((point) => `${point.lon},${point.lat}`)
      .join(";");

    const url =
  `https://router.project-osrm.org/route/v1/driving/${coordinates}` +
  "?overview=full&geometries=geojson&steps=true";

    const response = await fetch(url, {
      signal: mapPageAbortController?.signal
    });

    if (!response.ok) {
      throw new Error(
        `Dịch vụ tìm đường phản hồi lỗi (${response.status}).`
      );
    }

    const data = await response.json();

    if (data.code !== "Ok" || !data.routes?.length) {
      throw new Error(
        "Không tìm được tuyến đường phù hợp qua các điểm đã chọn."
      );
    }

    return data.routes[0];
  }

  // ĐI BỘ VÀ XE MÁY: sử dụng Worker Smartbook.
  if (!["walk", "motorcycle"].includes(mode)) {
    throw new Error("Phương tiện di chuyển không hợp lệ.");
  }

  const response = await fetch(
    "https://smartbook-map-api.truongthanh10101971.workers.dev/route",
    {
      method: "POST",
      headers: await mapApiHeaders({
        "Content-Type": "application/json"
      }),
      body: JSON.stringify({
        mode,
        points: validPoints
      }),
      signal: mapPageAbortController?.signal
    }
  );

  let data;

  try {
    data = await response.json();
  } catch (_) {
    throw new Error(
      "Không đọc được kết quả từ dịch vụ định tuyến."
    );
  }

  if (!response.ok || !data.success) {
    throw new Error(
      data.message ||
      `Dịch vụ định tuyến phản hồi lỗi (${response.status}).`
    );
  }

  if (
    !data.geometry ||
    !Number.isFinite(Number(data.distance)) ||
    !Number.isFinite(Number(data.duration))
  ) {
    throw new Error(
      "Dữ liệu tuyến đường trả về không hợp lệ."
    );
  }

  return data;
}



/* =========================================================
   9. RESET MAP VIEW
   ========================================================= */

function mapResetView() {
  const searchInput = mapGetElement(MAP_SELECTORS.searchInput);
  const origin = mapGetElement(MAP_SELECTORS.origin);
  const destination = mapGetElement(MAP_SELECTORS.destination);

  if (searchInput) {
    searchInput.value = "";
  }

  [origin, destination].forEach((input) => {
    if (!input) return;

    input.value = "";

    delete input.dataset.latitude;
    delete input.dataset.longitude;
    delete input.dataset.locationType;
  });

  mapUpdateSearchClearButton();
  mapClearSearchResults();
mapNearbyClear();
mapNearbySelectedCategory = "";
mapGetElement(
  MAP_SELECTORS.nearbyCategories
)?.querySelectorAll(".map-category-button")
.forEach((button) => {
  button.classList.remove("active");
  button.setAttribute("aria-pressed", "false");
});

  mapSetVisible(MAP_SELECTORS.routeSummary, false);

  mapSetText(MAP_SELECTORS.routeDistance, "—");
  mapSetText(MAP_SELECTORS.routeDuration, "—");
  mapSetText(MAP_SELECTORS.routeDestinationLabel, "Điểm đến");

  mapSetRouteMessage(
    "Nhập điểm xuất phát và điểm đến để bắt đầu.",
    "info"
  );

  mapSetLocationStatus("Chưa xác định vị trí");
  mapSetViewStatus("Sẵn sàng khám phá");

// Xóa tuyến đường cũ và trở về góc nhìn toàn Việt Nam.
mapRouteLayer?.clearLayers();
if (smartbookLeafletMap) {
  smartbookLeafletMap.setView(
    MAP_DEFAULT_CENTER,
    MAP_DEFAULT_ZOOM
  );
}
  origin?.focus();
}

/* =========================================================
   10. FULLSCREEN
   ========================================================= */

async function mapToggleFullscreen() {
  const mapCanvas = mapGetElement(MAP_SELECTORS.mapCanvas);

  if (!mapCanvas) return;

  try {
    if (!document.fullscreenElement) {
      if (!mapCanvas.requestFullscreen) {
        mapSetRouteMessage(
          "Trình duyệt chưa hỗ trợ chế độ toàn màn hình.",
          "warning"
        );
        return;
      }

      await mapCanvas.requestFullscreen();
    } else {
      await document.exitFullscreen();
    }
  } catch (error) {
    console.error("Smartbook fullscreen error:", error);

    mapSetRouteMessage(
      "Không thể mở chế độ toàn màn hình.",
      "warning"
    );
  }
}

/* =========================================================
   11. BIND EVENTS
   ========================================================= */


/* =========================================================
   11. BIND EVENTS
   Gắn sự kiện cho tìm kiếm, GPS, lộ trình,
   điều khiển bản đồ và khám phá địa điểm xung quanh.
   ========================================================= */

function mapBindEvents() {
  mapPageAbortController?.abort();
  mapPageAbortController = new AbortController();

  const signal = mapPageAbortController.signal;

  const searchInput = mapGetElement(MAP_SELECTORS.searchInput);
  const searchClear = mapGetElement(MAP_SELECTORS.searchClear);

  const locateButton = mapGetElement(MAP_SELECTORS.locateButton);
  const useCurrentLocation = mapGetElement(
    MAP_SELECTORS.useCurrentLocation
  );

  const swapRoute = mapGetElement(MAP_SELECTORS.swapRoute);
  const calculateRoute = mapGetElement(MAP_SELECTORS.calculateRoute);

  const addRouteStop = mapGetElement("#map-add-route-stop");
  const routeStops = mapGetElement("#map-route-stops");

  const resetView = mapGetElement(MAP_SELECTORS.resetView);
  const fullscreen = mapGetElement(MAP_SELECTORS.fullscreen);

  const nearbyCategories = mapGetElement(
    MAP_SELECTORS.nearbyCategories
  );

  const nearbySearchButton = mapGetElement(
    MAP_SELECTORS.nearbySearchButton
  );

const historyClear = mapGetElement(MAP_SELECTORS.historyClear);

  /* -------------------------------------------------------
     1. SEARCH
     ------------------------------------------------------- */

  searchInput?.addEventListener(
    "input",
    () => {
      mapUpdateSearchClearButton();
      mapRenderSearchResults(searchInput.value);
    },
    { signal }
  );

  searchInput?.addEventListener(
    "keydown",
    (event) => {
      if (event.key === "Escape") {
        mapClearSearchResults();
      }

      if (event.key === "Enter") {
        const firstResult = mapGetElement(
          "#map-search-results .map-search-result"
        );

        if (firstResult) {
          event.preventDefault();
          firstResult.click();
        }
      }
    },
    { signal }
  );

  searchClear?.addEventListener(
    "click",
    mapClearSearch,
    { signal }
  );

  /* -------------------------------------------------------
     2. GPS
     ------------------------------------------------------- */

  locateButton?.addEventListener(
  "click",
  mapToggleGps,
  { signal }
);

useCurrentLocation?.addEventListener(
  "click",
  mapToggleGps,
  { signal }
);

  /* -------------------------------------------------------
     3. ROUTE
     ------------------------------------------------------- */

  swapRoute?.addEventListener(
    "click",
    mapSwapRoute,
    { signal }
  );

  calculateRoute?.addEventListener(
    "click",
    mapCalculateRoute,
    { signal }
  );

// Thêm điểm dừng trung gian.
addRouteStop?.addEventListener(
  "click",
  mapAddRouteStop,
  { signal }
);


// Sự kiện nhập địa chỉ và chọn gợi ý cho điểm dừng.
routeStops?.addEventListener(
  "input",
  (event) => {
    const input = event.target.closest(
      ".map-route-stop-input"
    );

    if (!input) return;

    // Nội dung đã thay đổi, tọa độ cũ không còn hợp lệ.
    delete input.dataset.latitude;
    delete input.dataset.longitude;

    clearTimeout(input._mapStopSearchTimer);

    const query = input.value.trim();

    if (query.length < 2) {
      mapCloseRouteStopSuggestions(input);
      return;
    }

    input._mapStopSearchTimer = setTimeout(() => {
      mapSearchRouteStopSuggestions(input, query);
    }, 450);
  },
  { signal }
);

// Chọn gợi ý hoặc xóa điểm dừng.
routeStops?.addEventListener(
  "click",
  (event) => {
    const suggestion = event.target.closest(
      ".map-route-stop-results .map-search-result"
    );

    if (suggestion) {
      mapSelectRouteStopSuggestion(suggestion);
      return;
    }

    const removeButton = event.target.closest(
      ".map-remove-route-stop"
    );

    if (removeButton) {
      mapRemoveRouteStop(removeButton);
    }
  },
  { signal }
);


  /* -------------------------------------------------------
     4. MAP CONTROLS
     ------------------------------------------------------- */

  resetView?.addEventListener(
    "click",
    mapResetView,
    { signal }
  );

  fullscreen?.addEventListener(
    "click",
    mapToggleFullscreen,
    { signal }
  );

  /* -------------------------------------------------------
     5. FULLSCREEN STATE
     Chỉ đăng ký một lần.
     ------------------------------------------------------- */

  document.addEventListener(
    "fullscreenchange",
    () => {
      const isFullscreen =
        document.fullscreenElement ===
        mapGetElement(MAP_SELECTORS.mapCanvas);

      const fullscreenButton = mapGetElement(
        MAP_SELECTORS.fullscreen
      );

      if (fullscreenButton) {
        fullscreenButton.title = isFullscreen
          ? "Thoát toàn màn hình"
          : "Phóng to bản đồ";

        const label = fullscreenButton.querySelector(
          ".map-tool-label"
        );

        if (label) {
          label.textContent = isFullscreen
            ? "Thu nhỏ"
            : "Toàn màn hình";
        }
      }

      setTimeout(() => {
        smartbookLeafletMap?.invalidateSize();
      }, 200);
    },
    { signal }
  );

  /* -------------------------------------------------------
     6. NEARBY CATEGORIES
     Chọn nhóm địa điểm cần khám phá.
     ------------------------------------------------------- */

  nearbyCategories?.querySelectorAll(
    ".map-category-button"
  ).forEach((button) => {
    button.addEventListener(
      "click",
      () => {
        mapNearbySelectedCategory =
          button.dataset.category || "";

        nearbyCategories.querySelectorAll(
          ".map-category-button"
        ).forEach((item) => {
          const selected = item === button;

          item.classList.toggle("active", selected);
          item.setAttribute(
            "aria-pressed",
            selected ? "true" : "false"
          );
        });

        const label =
          button.querySelector("small")?.textContent ||
          "địa điểm";

        mapNearbySetStatus(
          `Đã chọn nhóm ${label}. Nhấn Tìm quanh đây để khám phá.`
        );
      },
      { signal }
    );
  });

  /* -------------------------------------------------------
     7. NEARBY SEARCH
     ------------------------------------------------------- */

  nearbySearchButton?.addEventListener(
    "click",
    mapSearchNearbyPlaces,
    { signal }
  );

/* -------------------------------------------------------
   7A. SAVED PLACES
   ------------------------------------------------------- */

historyClear?.addEventListener(
  "click",
  mapClearSearchHistory,
  { signal }
);
  /* -------------------------------------------------------
     8. CLICK OUTSIDE SEARCH RESULTS
     ------------------------------------------------------- */

  document.addEventListener(
    "click",
    (event) => {
      const results = mapGetElement(
        MAP_SELECTORS.searchResults
      );

      if (!results) return;

      const searchCard = searchInput?.closest(
        ".map-search-card"
      );

      if (
        searchCard &&
        !searchCard.contains(event.target)
      ) {
        mapClearSearchResults();
      }
    },
    { signal }
  );

  /* -------------------------------------------------------
     9. TÌM NGƯỜI - CHIA SẺ VỊ TRÍ THÀNH VIÊN
     ------------------------------------------------------- */

  const peopleToggle = mapGetElement(
    "#map-people-share-toggle"
  );

  peopleToggle?.addEventListener(
    "click",
    () => {
      if (mapPeopleSharingEnabled) {
        mapPeopleStopSharing(true);
      } else {
        mapPeopleStartSharing();
      }
    },
    { signal }
  );

  // Tạm dừng chia sẻ khi tab bị ẩn, tiếp tục khi quay lại.
  document.addEventListener(
    "visibilitychange",
    mapPeopleHandleVisibilityChange,
    { signal }
  );
}


// =======================================================
// QUẢN LÝ ĐIỂM DỪNG TRUNG GIAN
// =======================================================

// Cập nhật số thứ tự và nhãn các điểm dừng.
function mapUpdateRouteStopLabels() {
  const container = mapGetElement("#map-route-stops");
  if (!container) return;

  container.querySelectorAll("[data-route-stop]").forEach(
    (item, index) => {
      const label = item.querySelector("label");
      const input = item.querySelector("input");

      if (label) {
        label.textContent = `Điểm dừng ${index + 1}`;
      }

      if (input) {
        input.placeholder = `Nhập địa điểm dừng ${index + 1}`;
      }
    }
  );
}

// Tạo thêm một ô nhập điểm dừng.
function mapAddRouteStop() {
  const container = mapGetElement("#map-route-stops");
  if (!container) return;

  const currentCount =
    container.querySelectorAll("[data-route-stop]").length;

  // Giới hạn tối đa 8 điểm dừng trung gian.
  if (currentCount >= 8) {
    mapGetElement("#map-route-message").textContent =
      "Mỗi hành trình chỉ hỗ trợ tối đa 8 điểm dừng trung gian.";
    return;
  }

  const item = document.createElement("div");
  item.className = "map-route-field map-route-stop-field";
  item.setAttribute("data-route-stop", "");

  item.innerHTML = `
    <span class="map-route-point map-route-point-stop"></span>

    <div class="map-route-input-wrap">
      <label>Điểm dừng ${currentCount + 1}</label>
      <input
        type="text"
        class="map-route-stop-input"
        placeholder="Nhập địa điểm dừng ${currentCount + 1}"
        autocomplete="off"
      >
    </div>

    <button
      type="button"
      class="map-field-action map-remove-route-stop"
      title="Xóa điểm dừng"
      aria-label="Xóa điểm dừng"
    >×</button>
  `;

  container.appendChild(item);
  mapUpdateRouteStopLabels();

  item.querySelector("input")?.focus();
}

// Xóa điểm dừng được chọn và đánh lại số thứ tự.
function mapRemoveRouteStop(button) {
  const item = button.closest("[data-route-stop]");
  if (!item) return;

  item.remove();
  mapUpdateRouteStopLabels();
}


// =======================================================
// GỢI Ý ĐỊA ĐIỂM CHO CÁC ĐIỂM DỪNG
// =======================================================

// Đóng danh sách gợi ý của một ô nhập.
function mapCloseRouteStopSuggestions(input) {
  const item = input?.closest("[data-route-stop]");
  item?.querySelector(".map-route-stop-results")?.remove();
}

// Tìm địa chỉ qua Smartbook Map API.
async function mapSearchRouteStopSuggestions(input, query) {
  const item = input.closest("[data-route-stop]");
  if (!item) return;

  const requestId =
    (input._mapStopRequestId || 0) + 1;

  input._mapStopRequestId = requestId;

  if (query.length < 2) {
    mapCloseRouteStopSuggestions(input);
    return;
  }

  // Hiển thị trạng thái đang tìm kiếm.
  let results = item.querySelector(".map-route-stop-results");

  if (!results) {
    results = document.createElement("div");
    results.className =
      "map-search-results map-route-stop-results";
    results.setAttribute("role", "listbox");
    item.appendChild(results);
  }

  results.textContent = "Đang tìm địa điểm...";

  try {
    const url =
      "https://smartbook-map-api.truongthanh10101971.workers.dev/geocode?q=" +
      encodeURIComponent(query);

    const response = await fetch(url, {
      headers: await mapApiHeaders(),
      signal: mapPageAbortController?.signal
    });

    if (!response.ok) {
      throw new Error("Không thể tìm địa điểm.");
    }

    const data = await response.json();

    // Bỏ qua kết quả của truy vấn cũ.
    if (input._mapStopRequestId !== requestId) return;

    results = item.querySelector(".map-route-stop-results");
    if (!results) return;

    results.replaceChildren();

    if (!Array.isArray(data) || data.length === 0) {
      results.textContent = "Không tìm thấy địa điểm phù hợp.";
      return;
    }

    data.slice(0, 7).forEach((place) => {
      const button = document.createElement("button");

      button.type = "button";
      button.className = "map-search-result";
      button.textContent = place.display_name || "Địa điểm";

      button.dataset.lat = place.lat;
      button.dataset.lon = place.lon;
      button.dataset.name = place.display_name || "";

      results.appendChild(button);
    });

  } catch (error) {
    if (error.name === "AbortError") return;
    if (input._mapStopRequestId !== requestId) return;

    results = item.querySelector(".map-route-stop-results");

    if (results) {
      results.textContent = "Lỗi tìm địa điểm. Anh thử lại nhé.";
    }

    console.error("Lỗi gợi ý điểm dừng:", error);
  }
}

// Chọn một địa điểm từ danh sách gợi ý.
function mapSelectRouteStopSuggestion(button) {
  const item = button.closest("[data-route-stop]");
  const input = item?.querySelector("input");

  if (!input) return;

  input.value = button.dataset.name || button.textContent;

  // Lưu tọa độ để dùng khi tính lộ trình.
  input.dataset.latitude = button.dataset.lat;
  input.dataset.longitude = button.dataset.lon;

  input._mapStopRequestId =
    (input._mapStopRequestId || 0) + 1;

  mapCloseRouteStopSuggestions(input);
}

/* =========================================================
   SMARTBOOK MAP - TÌM NGƯỜI
   Chia sẻ và hiển thị vị trí thành viên qua Firebase RTDB
   ========================================================= */

// Lấy tham chiếu các thành phần giao diện Tìm người.
function mapPeopleGetElements() {
  return {
    toggle: document.getElementById("map-people-share-toggle"),
    shareStatus: document.getElementById("map-people-share-status"),
    status: document.getElementById("map-people-status"),
    count: document.getElementById("map-people-count"),
    list: document.getElementById("map-people-list")
  };
}

// Cập nhật trạng thái và nội dung nút chia sẻ.
function mapPeopleUpdateShareUI() {
  const elements = mapPeopleGetElements();

  if (!elements.toggle) return;

  elements.toggle.textContent = mapPeopleSharingEnabled
    ? "Dừng chia sẻ"
    : "Bắt đầu chia sẻ";

  elements.toggle.classList.toggle(
    "active",
    mapPeopleSharingEnabled
  );

  elements.toggle.setAttribute(
    "aria-pressed",
    String(mapPeopleSharingEnabled)
  );

  if (elements.shareStatus) {
    elements.shareStatus.textContent =
      mapPeopleSharingEnabled
        ? "Đang chia sẻ vị trí của bạn"
        : "Bạn chưa chia sẻ vị trí";
  }
}

// Hiển thị thông báo trong khu vực Tìm người.
function mapPeopleSetStatus(message, type = "info") {
  const elements = mapPeopleGetElements();
  if (!elements.status) return;

  elements.status.textContent = message;
  elements.status.dataset.state = type;
}

// Gọi Firebase Realtime Database REST bằng ID Token hiện tại.
async function mapPeopleRequest(path, method = "GET", data = null, usePageSignal = true) {
  const user = auth.currentUser;

  if (!user) {
    throw new Error("Anh cần đăng nhập để sử dụng chức năng Tìm người.");
  }

  const token = await mapGetFirebaseIdToken();

  const url =
    `${MAP_PEOPLE_RTDB_URL}/${path}.json` +
    `?auth=${encodeURIComponent(token)}`;

  const options = {
    method,
    headers: {
      Accept: "application/json"
    },
        signal: usePageSignal
      ? mapPageAbortController?.signal
      : undefined
  };

  if (data !== null) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(data);
  }

  const response = await fetch(url, options);

  let result = null;

  try {
    result = await response.json();
  } catch (_) {
    // Một số phản hồi DELETE có thể không có nội dung.
  }

  if (!response.ok) {
    const detail =
      result?.error ||
      `Firebase RTDB phản hồi lỗi (${response.status}).`;

    throw new Error(String(detail));
  }

  return result;
}

// Lấy tọa độ GPS hiện tại dưới dạng Promise.
function mapPeopleGetGPSPosition() {
  return new Promise((resolve, reject) => {
    if (!navigator.geolocation) {
      reject(
        new Error("Trình duyệt không hỗ trợ xác định vị trí GPS.")
      );
      return;
    }

    navigator.geolocation.getCurrentPosition(
      (position) => {
        resolve({
          lat: position.coords.latitude,
          lon: position.coords.longitude
        });
      },
      (error) => {
        let message = "Không thể lấy vị trí hiện tại.";

        if (error.code === error.PERMISSION_DENIED) {
          message = "Anh chưa cấp quyền GPS cho Smartbook.";
        } else if (
          error.code === error.POSITION_UNAVAILABLE
        ) {
          message = "Thiết bị chưa xác định được vị trí.";
        } else if (error.code === error.TIMEOUT) {
          message = "Lấy vị trí GPS quá thời gian chờ.";
        }

        reject(new Error(message));
      },
      {
        enableHighAccuracy: true,
        timeout: 15000,
        maximumAge: 8000
      }
    );
  });
}

// Ghi vị trí hiện tại của tài khoản đang đăng nhập.
async function mapPeoplePublishCurrentLocation() {
  if (!mapPeopleSharingEnabled) return;
  if (document.visibilityState === "hidden") return;

  const user = auth.currentUser;

  if (!user) {
    throw new Error("Phiên đăng nhập không còn hợp lệ.");
  }

  const position = await mapPeopleGetGPSPosition();

// Chia sẻ vị trí cũng xác nhận GPS đang hoạt động.
mapGpsActive = true;
mapLastGpsPosition = {
  lat: position.lat,
  lon: position.lon
};

// Nếu Map đang mở, cập nhật marker GPS.
// Không tự di chuyển bản đồ mỗi lần timer chạy.
mapSetGpsButtonState(true);

mapShowCurrentLocation(
  position.lat,
  position.lon,
  false
);

  // Kiểm tra lại trạng thái sau khi chờ GPS.
  if (
    !mapPeopleSharingEnabled ||
    document.visibilityState === "hidden"
  ) {
    return;
  }

  const now = Date.now();

  const locationData = {
    lat: position.lat,
    lon: position.lon,
    updatedAt: now,
    expiresAt: now + MAP_PEOPLE_EXPIRE_TIME
  };

  await mapPeopleRequest(
    `liveLocations/${encodeURIComponent(user.uid)}`,
    "PUT",
    locationData
  );

  mapPeopleSetStatus(
    "Vị trí của anh đang được chia sẻ với thành viên Smartbook có quyền truy cập Map.",
    "success"
  );
  // Tải lại danh sách để hiển thị cả mình và các thành viên khác.
  mapPeopleRefreshLocations();
}

// Bắt đầu chu kỳ cập nhật vị trí.
function mapPeopleStartUpdateTimer() {
  clearInterval(mapPeopleUpdateTimer);

  mapPeopleUpdateTimer = setInterval(() => {
    if (
      !mapPeopleSharingEnabled ||
      document.visibilityState === "hidden"
    ) {
      return;
    }

    mapPeoplePublishCurrentLocation().catch((error) => {
      if (error.name === "AbortError") return;

      console.error(
        "Smartbook - Lỗi cập nhật vị trí:",
        error
      );

      mapPeopleSetStatus(
        error.message || "Không thể cập nhật vị trí.",
        "error"
      );
    });
  }, MAP_PEOPLE_UPDATE_INTERVAL);
}


/* =========================================================
   MAP - CHIA SẺ AVATAR VÀ TÊN THÀNH VIÊN
   Tạo thumbnail riêng, không thay đổi avatar Vault.
   ========================================================= */

const MAP_AVATAR_UPLOAD_URL =
  "https://smartbook-api.truongthanh10101971.workers.dev/map/avatar/upload";

const MAP_AVATAR_REMOVE_URL =
  "https://smartbook-api.truongthanh10101971.workers.dev/map/avatar/remove";

// Chuyển Blob thành thumbnail JPEG tối đa 512px.
async function mapPeopleCreateAvatarThumbnail(sourceBlob) {
  const bitmap = await createImageBitmap(sourceBlob);

  try {
    const maxSize = 512;
    const scale = Math.min(
      1,
      maxSize / Math.max(bitmap.width, bitmap.height)
    );

    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));

    const context = canvas.getContext("2d");

    if (!context) {
      throw new Error("Không thể tạo ảnh thumbnail.");
    }

    context.drawImage(
      bitmap,
      0,
      0,
      canvas.width,
      canvas.height
    );

    const thumbnail = await new Promise((resolve, reject) => {
      canvas.toBlob(
        (blob) => {
          if (blob) resolve(blob);
          else reject(new Error("Không thể xuất ảnh thumbnail."));
        },
        "image/jpeg",
        0.82
      );
    });

    if (thumbnail.size > 150 * 1024) {
      throw new Error("Ảnh avatar chia sẻ vượt quá 150 KB.");
    }

    return thumbnail;

  } finally {
    bitmap.close();
  }
}

// Tải avatar đã giải mã và tên lên Worker.
async function mapPeopleUploadMyAvatar() {
  const user = auth.currentUser;

  if (!user) {
    throw new Error("Phiên đăng nhập không còn hợp lệ.");
  }

  const { blob, displayName } =
    await personGetMapShareProfile();

  if (!mapPeopleSharingEnabled) return;

  const thumbnail =
    await mapPeopleCreateAvatarThumbnail(blob);

  if (!mapPeopleSharingEnabled) return;

  const token = await user.getIdToken();

  const formData = new FormData();
  formData.append("file", thumbnail, "map-avatar.jpg");
  formData.append("displayName", displayName);

  const response = await fetch(MAP_AVATAR_UPLOAD_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`
    },
    body: formData
  });

  const result = await response.json().catch(() => ({}));

  if (!response.ok || !result.success) {
    throw new Error(
      result.message || "Không thể chia sẻ avatar."
    );
  }

  console.log("Smartbook Map: Đã chia sẻ avatar.");
}

// Xóa avatar chia sẻ của tài khoản hiện tại.
async function mapPeopleRemoveMyAvatar() {
  const user = auth.currentUser;
  if (!user) return;

  const token = await user.getIdToken();

  const response = await fetch(MAP_AVATAR_REMOVE_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json"
    }
  });

  const result = await response.json().catch(() => ({}));

  if (!response.ok || !result.success) {
    throw new Error(
      result.message || "Không thể xóa avatar chia sẻ."
    );
  }

  console.log("Smartbook Map: Đã xóa avatar chia sẻ.");
}


// Bật chia sẻ vị trí.
async function mapPeopleStartSharing() {
  if (!auth.currentUser) {
    mapPeopleSetStatus(
      "Anh cần đăng nhập trước khi chia sẻ vị trí.",
      "error"
    );
    return;
  }

  if (!navigator.geolocation) {
    mapPeopleSetStatus(
      "Trình duyệt không hỗ trợ GPS.",
      "error"
    );
    return;
  }

  mapPeopleSharingEnabled = true;
  mapPeopleUpdateShareUI();

  mapPeopleSetStatus(
    "Đang lấy vị trí GPS của anh...",
    "info"
  );

  try {
    	await mapPeoplePublishCurrentLocation();
	await mapPeopleUploadMyAvatar();
	mapPeopleStartUpdateTimer();

    mapPeopleRefreshLocations();

  } catch (error) {
    console.error(
      "Smartbook - Không thể bật chia sẻ vị trí:",
      error
    );

    mapPeopleSharingEnabled = false;
    clearInterval(mapPeopleUpdateTimer);
    mapPeopleUpdateTimer = null;

    mapPeopleUpdateShareUI();

    mapPeopleSetStatus(
      error.message ||
      "Không thể bật chia sẻ vị trí. Anh kiểm tra quyền GPS và quyền truy cập Map nhé.",
      "error"
    );
  }
}

// Xóa vị trí của tài khoản hiện tại khỏi RTDB.
async function mapPeopleRemoveMyLocation(usePageSignal = true) {
  const user = auth.currentUser;
  if (!user) return;

  await mapPeopleRequest(
    `liveLocations/${encodeURIComponent(user.uid)}`,
    "DELETE",
    null,
    usePageSignal
  );
}


/* =========================================================
   TẮT CHIA SẺ VỊ TRÍ
   Xóa cả vị trí và avatar công khai trên Map.
   Không ảnh hưởng avatar riêng tư trong Person.
   ========================================================= */
async function mapPeopleStopSharing(showMessage = true) {
  // Tắt trạng thái chia sẻ và dừng bộ đếm cập nhật GPS.
  mapPeopleSharingEnabled = false;
  clearInterval(mapPeopleUpdateTimer);
  mapPeopleUpdateTimer = null;
  mapPeopleUpdateShareUI();

  // Thử xóa vị trí và avatar độc lập để lỗi một phần
  // không ngăn việc dọn dẹp phần còn lại.
  const locationResult = await Promise.allSettled([
    mapPeopleRemoveMyLocation()
  ]);

  const avatarResult = await Promise.allSettled([
    mapPeopleRemoveMyAvatar()
  ]);

  // Cập nhật lại danh sách thành viên trên bản đồ.
  await mapPeopleRefreshLocations();

  const locationDeleted = locationResult[0].status === "fulfilled";
  const avatarDeleted = avatarResult[0].status === "fulfilled";

  if (showMessage) {
    if (locationDeleted && avatarDeleted) {
      mapPeopleSetStatus(
        "Đã tắt chia sẻ và xóa vị trí, avatar của anh khỏi Map.",
        "success"
      );
    } else {
      console.error(
        "Smartbook Map - Kết quả xóa chia sẻ:",
        { locationResult, avatarResult }
      );

      mapPeopleSetStatus(
        "Đã tắt chia sẻ nhưng chưa xóa được toàn bộ dữ liệu. Anh thử tắt lại sau nhé.",
        "warning"
      );
    }
  }
}


// Tạo lớp marker riêng cho các thành viên.
function mapPeopleEnsureLayer() {
  if (!smartbookLeafletMap || !window.L) return null;

  if (!mapPeopleLayer) {
    mapPeopleLayer = window.L.layerGroup()
      .addTo(smartbookLeafletMap);
  }

  return mapPeopleLayer;
}

// Xóa marker và danh sách cũ.
function mapPeopleClearDisplay() {
  mapPeopleLayer?.clearLayers();

  const elements = mapPeopleGetElements();

  if (elements.list) {
    elements.list.replaceChildren();

    const empty = document.createElement("p");
    empty.className = "map-people-empty";
    empty.textContent =
      "Chưa có thành viên nào chia sẻ vị trí.";

    elements.list.appendChild(empty);
  }

  if (elements.count) {
    elements.count.textContent = "0";
  }
}


/* =========================================================
   TẢI AVATAR VÀ TÊN THÀNH VIÊN TỪ SMARTBOOK API
   Cache ảnh trong phiên để tránh tải lặp lại khi refresh.
   ========================================================= */

const MAP_AVATAR_VIEW_URL =
  "https://smartbook-api.truongthanh10101971.workers.dev/map/avatar/";

const mapPeopleAvatarCache = new Map();

async function mapPeopleLoadSharedAvatar(uid) {
  // Dùng lại ảnh đã tải trong phiên hiện tại.
  if (mapPeopleAvatarCache.has(uid)) {
    return mapPeopleAvatarCache.get(uid);
  }

  const user = auth.currentUser;
  if (!user) return null;

  try {
    const token = await user.getIdToken();

    const response = await fetch(
      `${MAP_AVATAR_VIEW_URL}${encodeURIComponent(uid)}`,
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${token}`
        }
      }
    );

    if (!response.ok) return null;

    const blob = await response.blob();
    if (!blob.size) return null;

    const avatarUrl = URL.createObjectURL(blob);

    // Worker gửi tên hiển thị qua response header.
    let displayName = "Thành viên Smartbook";

    const nameHeader =
      response.headers.get("X-Map-Display-Name");

    if (nameHeader) {
      try {
        displayName = decodeURIComponent(nameHeader);
      } catch {
        displayName = nameHeader;
      }
    }

    const profile = {
      avatarUrl,
      displayName
    };

    mapPeopleAvatarCache.set(uid, profile);

    return profile;
  } catch (error) {
    console.warn(
      "Smartbook Map - Không tải được avatar:",
      uid,
      error
    );
    return null;
  }
}



/* =========================================================
   HIỂN THỊ VỊ TRÍ THÀNH VIÊN
   Mỗi thành viên chỉ hiển thị avatar và tên.
   Giữ nguyên Marker, Popup và thao tác di chuyển bản đồ.
   ========================================================= */
function mapPeopleRenderLocations(locations, replaceLayer = false) {
  const elements = mapPeopleGetElements();
  const user = auth.currentUser;

  if (!elements.list) return;

  const now = Date.now();

  // Chỉ nhận các vị trí còn hiệu lực và có tọa độ hợp lệ.
  const validLocations = (Array.isArray(locations)
    ? locations
    : []
  ).filter((item) => {
    const lat = Number(item.lat);
    const lon = Number(item.lon);
    const expiresAt = Number(item.expiresAt);

    return (
      item.uid &&
      Number.isFinite(lat) &&
      Number.isFinite(lon) &&
      lat >= -90 &&
      lat <= 90 &&
      lon >= -180 &&
      lon <= 180 &&
      Number.isFinite(expiresAt) &&
      expiresAt > now
    );
  });

  if (replaceLayer) {
    mapPeopleEnsureLayer()?.clearLayers();
  }

  elements.list.replaceChildren();

  if (elements.count) {
    elements.count.textContent =
      String(validLocations.length);
  }

  if (!validLocations.length) {
    const empty = document.createElement("p");
    empty.className = "map-people-empty";
    empty.textContent =
      "Chưa có thành viên nào chia sẻ vị trí.";

    elements.list.appendChild(empty);
    return;
  }

  const layer = mapPeopleEnsureLayer();

  validLocations.forEach((item) => {
    const lat = Number(item.lat);
    const lon = Number(item.lon);
    const isMe = item.uid === user?.uid;

    // Tạo Marker cho thành viên.
    let marker = null;
    let popupTitle = null;

    if (layer && window.L) {
      marker = window.L.marker([lat, lon]);

      const popup = document.createElement("div");
      popup.className = "map-people-popup";

      popupTitle = document.createElement("strong");
      popupTitle.textContent = "Đang tải...";

      popup.appendChild(popupTitle);

      marker.bindPopup(popup);
      marker.addTo(layer);
    }

    // Tạo dòng thành viên chỉ gồm avatar và tên.
    const button = document.createElement("button");
    button.type = "button";
    button.className = "map-people-member";

    const avatar = document.createElement("img");
    avatar.className = "map-people-avatar";
    avatar.alt = "";
    avatar.src = "";

    const name = document.createElement("strong");
    name.textContent = "Đang tải...";

    button.append(avatar, name);

    // Bấm vào thành viên để di chuyển bản đồ đến vị trí đó.
    button.addEventListener("click", () => {
      if (!smartbookLeafletMap) return;

      smartbookLeafletMap.flyTo(
        [lat, lon],
        16,
        { duration: 0.8 }
      );

      marker?.openPopup();
    });

    elements.list.appendChild(button);

    // Tải avatar và tên bất đồng bộ.
    mapPeopleLoadSharedAvatar(item.uid).then((profile) => {
      // Thành viên có thể đã biến mất khỏi danh sách.
      if (!button.isConnected) return;

      
if (profile) {
  // Hiển thị avatar và tên trong danh sách thành viên.
  avatar.src = profile.avatarUrl;
  name.textContent = profile.displayName;

  // Cập nhật tên trong popup của marker.
  if (popupTitle) {
    popupTitle.textContent = profile.displayName;
  }

  // Thay marker Leaflet mặc định bằng avatar thành viên.
  if (marker && window.L) {
    const markerFrame = document.createElement("div");
    markerFrame.className = "map-people-marker-frame";
    const markerAvatar = document.createElement("img");
    markerAvatar.src = profile.avatarUrl;
    markerAvatar.alt = "";
    markerAvatar.draggable = false;
    markerFrame.appendChild(markerAvatar);
    marker.setIcon(
      window.L.divIcon({
        className: "map-people-avatar-marker",
        html: markerFrame,
        iconSize: [52, 52],
        iconAnchor: [26, 26],
        popupAnchor: [0, -26]
      })
    );
  }
}

	else {
        // Trường hợp thành viên chưa có avatar chia sẻ.
        avatar.remove();

        const fallbackName = isMe
          ? "Bạn"
          : "Thành viên Smartbook";

        name.textContent = fallbackName;

        if (popupTitle) {
          popupTitle.textContent = fallbackName;
        }
      }
    });
  });
}


// Đọc vị trí của tất cả thành viên được phép chia sẻ.
async function mapPeopleRefreshLocations() {
  if (!auth.currentUser) return;

  const requestId = ++mapPeopleRequestId;

  try {
    const data = await mapPeopleRequest("liveLocations");

    // Bỏ qua phản hồi cũ.
    if (requestId !== mapPeopleRequestId) return;

    const now = Date.now();

    const locations = Object.entries(data || {})
      .map(([uid, value]) => ({
        uid,
        ...(value || {})
      }))
      .filter((item) => {
        return (
          Number(item.expiresAt) > now &&
          Number.isFinite(Number(item.lat)) &&
          Number.isFinite(Number(item.lon))
        );
      });

    mapPeopleRenderLocations(locations, true);

    if (!locations.length && !mapPeopleSharingEnabled) {
      mapPeopleSetStatus(
        "Hiện chưa có thành viên nào chia sẻ vị trí.",
        "info"
      );
    }

  } catch (error) {
    if (error.name === "AbortError") return;
    if (requestId !== mapPeopleRequestId) return;

    console.error(
      "Smartbook - Lỗi tải vị trí thành viên:",
      error
    );

    mapPeopleSetStatus(
      "Không thể tải vị trí thành viên. Anh kiểm tra trạng thái duyệt và quyền Map trong tài khoản nhé.",
      "error"
    );
  }
}

// Khởi động việc đọc vị trí thành viên định kỳ.
function mapPeopleStartRefreshTimer() {
  clearInterval(mapPeopleRefreshTimer);

  mapPeopleRefreshLocations();

  mapPeopleRefreshTimer = setInterval(() => {
    if (document.visibilityState === "visible") {
      mapPeopleRefreshLocations();
    }
  }, MAP_PEOPLE_UPDATE_INTERVAL);
}

// Xử lý khi người dùng chuyển tab hoặc quay lại trang.
function mapPeopleHandleVisibilityChange() {
  if (document.visibilityState === "hidden") {
    clearInterval(mapPeopleUpdateTimer);
    mapPeopleUpdateTimer = null;

    // Tạm ngừng chia sẻ khi trang bị ẩn.
    if (mapPeopleSharingEnabled) {
      mapPeopleRemoveMyLocation().catch((error) => {
        console.warn(
          "Không thể xóa vị trí khi ẩn trang:",
          error
        );
      });
    }

    return;
  }

  if (mapPeopleSharingEnabled) {
    mapPeoplePublishCurrentLocation()
      .then(mapPeopleStartUpdateTimer)
      .catch((error) => {
        mapPeopleSetStatus(
          error.message || "Không thể cập nhật vị trí GPS.",
          "error"
        );
      });
  }

  mapPeopleRefreshLocations();
}

// Khởi tạo chức năng Tìm người khi mở trang Map.
function mapPeopleInitialize() {
  mapPeopleUpdateShareUI();
  mapPeopleClearDisplay();

  mapPeopleStartRefreshTimer();
}


/* =========================================================
   DỌN DẸP GIAO DIỆN TÌM NGƯỜI KHI RỜI TRANG MAP
   Không dừng chia sẻ vị trí khi chuyển trang.
   ========================================================= */

function mapPeopleDestroy() {
  // Chỉ dừng timer tải danh sách thành viên.
  // Timer cập nhật GPS của tài khoản vẫn tiếp tục chạy.
  clearInterval(mapPeopleRefreshTimer);
  mapPeopleRefreshTimer = null;

  // Hủy các yêu cầu tải danh sách cũ.
  mapPeopleRequestId++;

  // Xóa marker khỏi giao diện bản đồ.
  mapPeopleLayer?.clearLayers();
  mapPeopleLayer = null;

  // Không thay đổi mapPeopleSharingEnabled.
  // Không xóa vị trí đang chia sẻ.
  // Không dừng mapPeopleUpdateTimer.
}


/* =========================================================
   KHỞI TẠO / HỦY TRANG MAP
   Tương thích với navigation.js
========================================================= */


export function initPage() {
  mapBindEvents();

  mapInitializeSavedPlaces();

  // Khôi phục trạng thái GPS và chia sẻ.
  mapSetGpsButtonState(mapGpsActive);
  mapPeopleInitialize();

  // Tạo bản đồ và khôi phục tọa độ gần nhất.
  mapInitializeLeaflet();

// Khôi phục giao diện và phiên dẫn đường đang hoạt động.
mapNavigationInitialize();
}


export function destroyPage() {
// Dừng chia sẻ và dọn dữ liệu vị trí của trang Map.
  mapPeopleDestroy();
  if (mapPageAbortController) {
    mapPageAbortController.abort();
    mapPageAbortController = null;
  }

  // Hủy instance Leaflet khi rời trang.
  if (smartbookLeafletMap) {
    smartbookLeafletMap.remove();
    smartbookLeafletMap = null;
  }

  mapRouteLayer = null;
  mapGpsLayer = null;
mapNearbyLayer = null;
mapNearbyPlaces = [];
mapNearbySelectedCategory = "";
// Khôi phục giao diện và phiên dẫn đường đang hoạt động.
mapNavigationInitialize();
}