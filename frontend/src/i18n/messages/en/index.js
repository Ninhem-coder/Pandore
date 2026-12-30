/** Every English string, merged. Loaded on demand by `core.js`: one import per area. */
import shellMessages from "./shell.js";
import accountMessages from "./account.js";
import alertsMessages from "./alerts.js";
import appsMessages from "./apps.js";
import complianceMessages from "./compliance.js";
import devicesMessages from "./devices.js";
import exportMessages from "./export.js";
import labelsMessages from "./labels.js";
import overviewMessages from "./overview.js";
import secureScoreMessages from "./secureScore.js";
import vanitasMessages from "./vanitas.js";
import vanitasActivityMessages from "./vanitasActivity.js";
import vanitasAdminMessages from "./vanitasAdmin.js";
import vanitasAppsMessages from "./vanitasApps.js";
import vanitasDeviceMessages from "./vanitasDevice.js";
import vanitasDocsMessages from "./vanitasDocs.js";
import vanitasOverviewMessages from "./vanitasOverview.js";
import vanitasSecurityMessages from "./vanitasSecurity.js";
import vulnerabilitiesMessages from "./vulnerabilities.js";

export default Object.assign({}, shellMessages, accountMessages, alertsMessages, appsMessages, complianceMessages, devicesMessages, exportMessages, labelsMessages, overviewMessages, secureScoreMessages, vanitasMessages, vanitasActivityMessages, vanitasAdminMessages, vanitasAppsMessages, vanitasDeviceMessages, vanitasDocsMessages, vanitasOverviewMessages, vanitasSecurityMessages, vulnerabilitiesMessages);
