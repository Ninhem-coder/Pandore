import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App.jsx";
import { loadLang, storedLang } from "./i18n/core.js";
import "./styles.css";

// Only the language in use is downloaded, before the first render. If it cannot be, the app still
// starts (keys instead of texts) rather than leaving a blank page.
loadLang(storedLang())
  .catch(() => {})
  .then(() => {
    ReactDOM.createRoot(document.getElementById("root")).render(
      <React.StrictMode>
        <App />
      </React.StrictMode>
    );
  });
