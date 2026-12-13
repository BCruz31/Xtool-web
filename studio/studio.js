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
async function check() {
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
    $("notice").textContent =
      e.message + ". Signing disabled. Reload to retry.";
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
  try {
    const m = await request("preview", { key: item.key });
    const title = [m.name, m.version, m.bundle].filter(Boolean).join(" · ");
    b.textContent = title + " — " + details;
    if (m.icon?.startsWith("data:image/png;base64,")) {
      const img = document.createElement("img");
      img.width = img.height = 54;
      img.alt = "Original app icon";
      img.src = m.icon;
      b.prepend(img);
    } else b.append(" · No standalone icon preview");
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
  } catch {
    b.textContent = "Preview unavailable · " + details;
  }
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
  if (!ready || !key || busy) return;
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
    deviceName: $("deviceName").value,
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
