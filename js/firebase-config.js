
/* =========================================================
   SMARTBOOK - FIREBASE CONFIGURATION
   Firebase Project: smartbook-141d6
   ========================================================= */

// Firebase SDK
import {initializeApp, getApp, getApps} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-app.js";
import { getAuth} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-auth.js";
import { getFirestore} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-firestore.js";
import { getDatabase} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-database.js";

// =========================================================
// FIREBASE WEB CONFIG
// =========================================================

const firebaseConfig = {
  apiKey: "AIzaSyDS0VTTMS235T3y1_WdPs0dwmKImHsd43c",
  authDomain: "smartbook-141d6.firebaseapp.com",
  databaseURL: "https://smartbook-141d6-default-rtdb.asia-southeast1.firebasedatabase.app",
  projectId: "smartbook-141d6",
  storageBucket: "smartbook-141d6.firebasestorage.app",
  messagingSenderId: "641294755466",
  appId: "1:641294755466:web:75fe2c6c90b44a87112f73"
};

// =========================================================
// INITIALIZE FIREBASE
// =========================================================

const app = getApps().length
  ? getApp()
  : initializeApp(firebaseConfig);

// =========================================================
// FIREBASE SERVICES
// =========================================================

const auth = getAuth(app);
const db = getFirestore(app);
const rtdb = getDatabase(app);

// =========================================================
// EXPORT
// =========================================================

export {
  app,
  auth,
  db,
  rtdb,
  firebaseConfig
};
