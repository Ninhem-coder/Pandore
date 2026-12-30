import { loadLang } from "./src/i18n/core.js";

// The app loads the interface language before its first render (main.jsx): same thing here.
await loadLang("fr");
