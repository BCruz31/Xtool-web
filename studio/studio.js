"use strict";
const $ = (id) => document.getElementById(id);
const stages = [
  "retrieving",
  "authenticating",
  "two_factor_required",
  "authenticated",
  "provisioning",
  "provisioned",
  "signed",
  "packaging",
  "returning",
  "complete",
];
let ready = false,
  busy = false,
  key = null,
  id = null;
function gate() {
  $("device").disabled = busy;
  $("detect").hidden = busy;
  $("fields").disabled = !ready || busy || !key;
  $("cancel").disabled = !busy || !id;
}
async function request(action, data = {}, headers = {}, signal) {
  const path = action.startsWith("/") ? action : "/signing/" + action;
  const binary = data instanceof Blob;
  const res = await fetch(path, {
    method: "POST",
    headers: {
      "X-XTool-CSRF": "1",
      "Content-Type": binary ? "application/octet-stream" : "application/json",
      ...headers,
    },
    body: binary ? data : JSON.stringify(data),
    cache: "no-store",
    redirect: action === "/logout" ? "follow" : "error",
    signal,
  });
  if (res.status === 401) {
    location.replace("/");
    throw Error("Sign in again");
  }
  if (action === "/logout" && res.ok) return;
  const result = await res.json();
  if (!res.ok) {
    const failed = Object.entries(result.checks || {})
      .filter(([, v]) => v !== "passed")
      .map(([k]) => k.replaceAll("_", " "));
    if (action === "preview") {
      const reason = {
        read: "Couldn’t download the saved IPA",
        zip: "Saved file isn’t a readable ZIP archive",
        layout: "Expected one app in the IPA’s Payload folder",
        size: "App metadata exceeds the preview limit",
        plist: "The app’s Info.plist is unreadable",
        metadata: "Couldn’t read the app metadata",
      }[result.preview_error];
      throw Error(reason || "Preview request failed (" + res.status + ")");
    }
    if (failed.includes("vault configuration")) {
      const reason = {
        missing: "Render didn’t supply SIGNING_VAULT_KEY to this service",
        empty: "SIGNING_VAULT_KEY is empty in Render",
        unreadable: "Render couldn’t read the SIGNING_VAULT_KEY secret file",
        short: "The configured SIGNING_VAULT_KEY is too short",
        format: "Render supplied an unsupported SIGNING_VAULT_KEY format",
      }[result.checks.vault_configuration];
      throw Error(
        (reason || "The server couldn’t initialize encryption") +
          ". Your saved IPA is unaffected",
      );
    }
    if (failed.some((k) => k.startsWith("vault ")))
      throw Error(
        "The server couldn’t verify encrypted identity storage (" +
          failed.join(", ") +
          "). Your saved IPA is unaffected",
      );
    throw Error(
      failed.length
        ? "Checks failed for " + failed.join(", ")
        : res.status === 429
          ? "Rate limit reached. Try again in one minute."
          : "Request failed (" + res.status + ")",
    );
  }
  return result;
}
$("logout").onclick = async () => {
  try {
    await request("/logout");
    location.replace("/");
  } catch {
    $("notice").textContent = "Unable to sign out. Try again.";
  }
};
$("retry").onclick = check;
async function check() {
  $("retry").hidden = true;
  $("notice").textContent = "Checking private storage and identity encryption…";
  try {
    const result = await request("ready");
    if (
      result.storage !== "passed" ||
      result.checks?.vault_configuration !== "passed"
    )
      throw Error("Storage unavailable");
    ready = true;
    $("notice").textContent = "Private storage and identity vault verified.";
    gate();
  } catch (e) {
    $("notice").textContent = e.message + ". Signing is paused.";
    $("retry").hidden = false;
  }
}
async function card(item, select = false) {
  const b = document.createElement("button");
  const details =
    new Date(item.uploaded).toLocaleString() +
    " · " +
    (item.bytes / 1048576).toFixed(1) +
    " MiB";
  b.disabled = true;
  b.textContent = "Inspecting… " + details;
  $("apps").append(b);
  let m;
  try {
    m = await request("preview", { key: item.key });
  } catch (error) {
    m = { name: "Saved IPA · " + error.message, unavailable: true };
  }
  const title = [m.name, m.version, m.bundle].filter(Boolean).join(" · ");
  b.textContent = title + " — " + details;
  if (m.icon?.startsWith("data:image/png;base64,")) {
    const img = document.createElement("img");
    img.width = img.height = 54;
    img.alt = "Original app icon";
    img.src = m.icon;
    b.prepend(img);
  } else if (!m.unavailable) b.append(" · No standalone icon preview");
  b.disabled = false;
  b.onclick = () => {
    if (busy) return;
    for (const app of $("apps").children)
      app.setAttribute("aria-pressed", String(app === b));
    key = item.key;
    $("selection").textContent = title;
    $("delivery").hidden = true;
    $("links").disabled = true;
    $("status").textContent = "";
    $("progress").value = 0;
    gate();
  };
  if (select) b.click();
}
async function recover() {
  let cursor = null,
    count = 0;
  try {
    do {
      const page = await request("inventory", { cursor });
      for (const item of page.artifacts) {
        await card(item);
        count++;
      }
      cursor = page.cursor;
    } while (cursor);
    $("inventory").textContent = count
      ? count + " saved IPA(s)"
      : "No saved apps found.";
  } catch {
    $("inventory").textContent =
      "Could not finish listing saved apps. Reload to retry.";
  }
}
$("file").onchange = async () => {
  const file = $("file").files[0];
  if (!file) return;
  const controller = new AbortController(),
    signal = controller.signal;
  let session;
  $("file").disabled = true;
  $("stop").hidden = false;
  $("stop").onclick = () => controller.abort();
  const report = (text) => ($("transfer").textContent = text);
  try {
    report("Starting upload…");
    const start = await request("/upload/start", { size: file.size });
    session = start.session;
    const parts = [];
    for (let offset = 0; offset < file.size; offset += start.partSize) {
      const chunk = file.slice(offset, offset + start.partSize);
      for (let attempt = 1; ; attempt++) {
        try {
          parts.push(
            await request(
              "/upload/part",
              chunk,
              {
                "X-Upload-Session": session,
                "X-Part": String(parts.length + 1),
              },
              signal,
            ),
          );
          break;
        } catch (e) {
          if (signal.aborted || attempt >= 3) throw e;
        }
      }
      report(
        "Uploading " +
          Math.round(((offset + chunk.size) / file.size) * 100) +
          "%",
      );
    }
    $("stop").hidden = true;
    const result = await request(
      "/upload/complete",
      { parts },
      { "X-Upload-Session": session },
    );
    session = null;
    report("Uploaded. Inspecting app…");
    await card({ ...result, uploaded: Date.now(), bytes: file.size }, true);
    report("Upload complete.");
    $("inventory").textContent = "Saved apps";
  } catch (e) {
    report(
      signal.aborted
        ? "Upload canceled."
        : "Upload failed. Check that the IPA is at most 512 MiB.",
    );
    if (session)
      try {
        await request("/upload/abort", {}, { "X-Upload-Session": session });
      } catch {
        report("Upload stopped. Multipart cleanup could not be confirmed.");
      }
  } finally {
    $("stop").hidden = true;
    $("file").value = "";
    $("file").disabled = false;
  }
};
function render(s) {
  $("status").textContent =
    s.stage === "revocation_blocked"
      ? "Stopped because Apple certificate replacement would require revocation."
      : s.stage.replaceAll("_", " ");
  $("progress").value = Math.max($("progress").value, stages.indexOf(s.stage));
  $("verify").hidden = s.stage !== "two_factor_required" || s.done;
  if (s.stage === "team_required" && $("team").hidden)
    $("teams").replaceChildren(...s.teams.map((t) => new Option(t, t)));
  $("team").hidden = s.stage !== "team_required" || s.done;
  if (s.done) {
    busy = false;
    $("links").disabled = s.stage !== "complete";
    gate();
  }
}
async function poll() {
  try {
    const result = await request("status", { id });
    render(result);
    if (!result.done) setTimeout(poll, 1200);
  } catch {
    $("status").textContent = "Connection interrupted. Retrying…";
    if (busy) setTimeout(poll, 4000);
  }
}
$("start").onsubmit = async (e) => {
  e.preventDefault();
  if (!ready || !key || busy || $("photo").disabled) return;
  busy = true;
  id = null;
  gate();
  $("progress").value = 0;
  $("links").disabled = true;
  $("delivery").hidden = true;
  const data = {
    key,
    appleID: $("appleID").value.trim(),
    password: $("password").value,
    udid: $("udid").value.trim(),
    deviceName: $("deviceName").value.trim() || "iPhone",
    consent: $("consent").checked,
  };
  $("password").value = "";
  try {
    const pending = request("start", data);
    data.password = "";
    id = (await pending).id;
    gate();
    await poll();
  } catch (e) {
    busy = false;
    gate();
    $("status").textContent = "Unable to start signing. " + e.message;
  }
};
$("verify").onsubmit = async (e) => {
  e.preventDefault();
  const code = $("code").value;
  $("code").value = "";
  try {
    await request("2fa", { id, code });
    $("verify").hidden = true;
  } catch {
    $("status").textContent = "Verification submission failed";
  }
};
$("team").onsubmit = async (e) => {
  e.preventDefault();
  try {
    await request("team", { id, teamID: $("teams").value });
    $("team").hidden = true;
  } catch {
    $("status").textContent = "Team selection failed";
  }
};
$("cancel").onclick = async () => {
  try {
    await request("cancel", { id });
    $("status").textContent = "Cancellation requested";
  } catch {
    $("status").textContent = "Cancellation failed";
  }
};
$("links").onclick = async () => {
  const job = id;
  try {
    const links = await request("links", { id });
    if (job !== id || $("links").disabled) return;
    $("download").href = links.download;
    $("install").href =
      "itms-services://?action=download-manifest&url=" +
      encodeURIComponent(links.manifest);
    $("delivery").hidden = false;
  } catch {
    $("status").textContent = "Unable to prepare links. Try again.";
  }
};
check().then(recover);

$("scan").onclick = () => $("photo").click();
function fillDevice(text) {
  const normalized = text.replace(/[–—‑−]/g, "-").replace(/ *- */g, "-");
  const ids = [
    ...new Set(
      (
        normalized.match(/\b(?:[\da-f]{8}-[\da-f]{16}|[\da-f]{40})\b/gi) || []
      ).map((v) => v.toLowerCase()),
    ),
  ];
  if (ids.length !== 1)
    throw Error(
      "Copy just one full UDID, or crop the photo to the UDID line and try again.",
    );
  $("udid").value = ids[0].length === 25 ? ids[0].toUpperCase() : ids[0];
  const name = text.match(/^\s*Device name[ \t]*:[ \t]*([^\r\n]{1,60})$/im);
  if (name && $("deviceName").value === "iPhone")
    $("deviceName").value = name[1].trim();
  $("scanStatus").textContent =
    "Found a UDID. Check every character against your device before signing.";
}
$("paste").onclick = async () => {
  try {
    fillDevice(await navigator.clipboard.readText());
  } catch (e) {
    $("scanStatus").textContent =
      e.name === "Error" ? e.message : "Tap the UDID field and choose Paste.";
  }
};
$("udid").oninput = () => {
  $("scanStatus").textContent = "";
};
let loading;
function loadReader() {
  if (!loading)
    loading = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = "/ocr/tesseract.min.js";
      script.onload = resolve;
      script.onerror = () => {
        loading = null;
        reject(Error());
      };
      document.head.append(script);
    });
  return loading;
}
$("photo").onchange = async () => {
  const file = $("photo").files[0];
  if (!file) return;
  $("photo").value = "";
  if (
    file.size > 12 * 1024 ** 2 ||
    !["image/png", "image/jpeg", "image/webp"].includes(file.type)
  ) {
    $("scanStatus").textContent =
      "Choose a cropped PNG, JPEG or WebP under 12 MB.";
    return;
  }
  $("scanStatus").textContent =
    "Reading on this device… First use downloads the text reader.";
  $("photo").disabled = $("paste").disabled = true;
  let worker;
  try {
    await loadReader();
    worker = await Tesseract.createWorker("eng", 1, {
      workerPath: "/ocr/worker.min.js",
      workerBlobURL: false,
      corePath: "/ocr/tesseract-core-lstm.wasm.js",
      langPath: "/ocr",
      cacheMethod: "none",
      errorHandler: () => {},
    });
    await worker.setParameters({ tessedit_pageseg_mode: "6" });
    const result = await worker.recognize(file);
    try {
      fillDevice(result.data.text);
    } catch {
      await worker.setParameters({
        tessedit_char_whitelist: "0123456789abcdefABCDEF-: ",
      });
      const retry = await worker.recognize(file);
      fillDevice(retry.data.text);
    }
  } catch {
    $("scanStatus").textContent =
      "Couldn’t read a unique UDID. Crop to one clear line or use Live Text in Photos and paste it.";
  } finally {
    if (worker) worker.terminate();
    $("photo").disabled = $("paste").disabled = false;
  }
};

let detecting = false;
function deviceSteps(active, message) {
  detecting = active;
  $("beginDevice").hidden = active;
  $("profileSteps").hidden = !active;
  $("deviceStatus").textContent = message;
}
$("beginDevice").onclick = async () => {
  if (busy) return;
  $("beginDevice").disabled = true;
  try {
    const { profile } = await request("/device/begin");
    $("profileDownload").href = profile;
    deviceSteps(
      true,
      "Download within two minutes. Keep this link private. Return to this tab after approval.",
    );
  } catch {
    deviceSteps(false, "Couldn’t start detection. Try again in a minute.");
  } finally {
    $("beginDevice").disabled = false;
  }
};
async function receiveDevice(receipt) {
  if (busy || $("getDevice").disabled) return;
  $("getDevice").disabled = true;
  try {
    const result = await request("/device/result", { receipt });
    if (result.state === "received") {
      fillDevice(result.udid);
      deviceSteps(
        false,
        "UDID filled below. Review it before signing. Remove the XTool profile in Settings if it remains listed.",
      );
      $("udid").scrollIntoView({ block: "center" });
    } else if (result.state === "waiting") {
      deviceSteps(
        true,
        "Waiting for iOS. After approving the profile, tap Check for my UDID.",
      );
    } else
      deviceSteps(
        false,
        "Check the UDID field in the tab where you started. If it’s empty, tap Check for my UDID there. Detection expires after eight minutes.",
      );
  } catch {
    deviceSteps(true, "Couldn’t check this request. Try again.");
  } finally {
    $("getDevice").disabled = false;
  }
}
$("getDevice").onclick = () => receiveDevice();
$("cancelDevice").onclick = async () => {
  try {
    await request("/device/cancel");
    deviceSteps(
      false,
      "Detection canceled. Discard the downloaded profile in Settings.",
    );
  } catch {
    $("deviceStatus").textContent =
      "Couldn’t cancel. The request expires within eight minutes.";
  }
};
document.onvisibilitychange = () => {
  if (detecting && !document.hidden) receiveDevice();
};
if (typeof location !== "undefined") {
  const match = location.hash.match(
    /^#device-return(?:=([A-Za-z0-9_-]{43}))?$/,
  );
  if (match) {
    history.replaceState(null, "", "/");
    receiveDevice(match[1]);
  }
}
