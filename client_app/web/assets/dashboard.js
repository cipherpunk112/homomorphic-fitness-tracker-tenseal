const byId = id => document.getElementById(id);
const longDate = new Intl.DateTimeFormat("en", { weekday: "short", month: "short", day: "numeric" });
const stepsNumber = new Intl.NumberFormat("en", { maximumFractionDigits: 2 });

function isoDate(date) {
  const fields = [String(date.getFullYear()).padStart(4, "0"), date.getMonth() + 1, date.getDate()];
  return fields.map(field => String(field).padStart(2, "0")).join("-");
}

function dateAtNoon(text) {
  return new Date(text + "T12:00:00");
}

function startOfWeek(text) {
  const day = dateAtNoon(text);
  day.setDate(day.getDate() - (day.getDay() + 6) % 7);
  return isoDate(day);
}

function textElement(tag, label, className) {
  const element = document.createElement(tag);
  element.textContent = label;
  if (className) element.className = className;
  return element;
}

function blank(container, label) {
  container.replaceChildren(textElement("span", label, "trace-empty"));
}

function traceLine(title, snippet) {
  const line = document.createElement("div");
  line.className = "trace-line";
  line.append(textElement("strong", title));
  if (snippet) line.append(textElement("code", snippet));
  return line;
}

export function setupDashboard({ request, showAuth, getSession, message }) {
  const stepForm = byId("steps-form");
  const stepDate = byId("step-date");
  const stepCount = byId("step-count");
  const stepPassphrase = byId("step-passphrase");
  const stepFeedback = byId("steps-feedback");
  const dailyTrace = byId("daily-trace");
  const weekForm = byId("weekly-form");
  const weekDate = byId("week-start");
  const weekPassphrase = byId("week-passphrase");
  const weekFeedback = byId("weekly-feedback");
  const weekTrace = byId("weekly-trace");
  const resultTrace = byId("result-trace");
  const keyForm = byId("key-form");
  const keySelect = byId("key-action");
  const keyPassphrase = byId("key-passphrase");
  const keyFeedback = byId("key-feedback");
  const keyList = byId("key-versions");
  let activeVersion = null;
  let pendingRotation = null;

  const today = new Date();
  byId("today-date").dateTime = isoDate(today);
  byId("today-date").textContent = longDate.format(today);
  stepDate.value = isoDate(today);
  weekDate.value = startOfWeek(stepDate.value);
  const days = [...byId("week-strip").querySelectorAll("li")];

  function renderDayStatus(loggedDays, queried) {
    const monday = dateAtNoon(weekDate.value);
    days.forEach((day, index) => {
      const date = new Date(monday);
      date.setDate(date.getDate() + index);
      const logged = loggedDays.includes(isoDate(date));
      day.classList.toggle("logged", logged);
      const label = Number.isNaN(date.getTime()) ? day.firstElementChild.textContent : longDate.format(date);
      day.title = label + (queried ? (logged ? " · Logged" : " · No entry") : "");
      day.setAttribute("aria-label", day.title);
    });
  }

  function resetWeek() {
    ["weekly-total", "weekly-average", "weekly-count"].forEach(id => { byId(id).textContent = "—"; });
    blank(weekTrace, "Get a weekly total to see the encrypted sum.");
    blank(resultTrace, "Decrypt a week to see the calculation.");
    renderDayStatus([], false);
    message(weekFeedback);
  }

  resetWeek();
  weekDate.addEventListener("change", () => {
    if (weekDate.value) weekDate.value = startOfWeek(weekDate.value);
    resetWeek();
  });

  async function runSteps(event) {
    event.preventDefault();
    const account = getSession();
    if (!account) {
      showAuth();
      return;
    }
    const button = stepForm.querySelector("button[type='submit']");
    button.disabled = true;
    const body = { day: stepDate.value, steps: Number(stepCount.value), passphrase: stepPassphrase.value };
    message(stepFeedback, "Encrypting and uploading…");
    try {
      const result = await request("/api/steps?include_trace=true", { method: "POST", body, needsSession: true });
      if (account !== getSession()) return;
      dailyTrace.replaceChildren(traceLine(
        `${result.day} · Key v${result.version} · ${stepsNumber.format(result.ciphertext.bytes)} bytes`,
        result.ciphertext.preview,
      ));
      message(stepFeedback, "Encrypted steps saved.");
      stepCount.value = "";
      if (startOfWeek(result.day) === weekDate.value) resetWeek();
    } catch (error) {
      if (account === getSession()) message(stepFeedback, error.message, true);
    } finally {
      button.disabled = false;
      stepPassphrase.value = "";
    }
  }

  function renderEncrypted(result) {
    const lines = result.encrypted_subtotals.map(item => traceLine(
      `Key v${item.version} · ${item.days_logged} ${item.days_logged === 1 ? "entry" : "entries"} · ${stepsNumber.format(item.bytes)} bytes`,
      item.preview,
    ));
    if (lines.length) weekTrace.replaceChildren(...lines);
    else blank(weekTrace, "No encrypted entries for this week.");
    byId("weekly-count").textContent = `${result.days_logged} / 7`;
    renderDayStatus(result.days, true);
  }

  async function runWeek(decrypt) {
    const account = getSession();
    if (!account) {
      showAuth();
      return;
    }
    if (!weekDate.reportValidity()) return;
    if (decrypt && !weekPassphrase.value) {
      message(weekFeedback, "Enter your encryption passphrase to decrypt the total.", true);
      weekPassphrase.focus();
      return;
    }
    const selectedWeek = startOfWeek(weekDate.value);
    weekDate.value = selectedWeek;
    const buttons = [...weekForm.querySelectorAll("button")];
    const body = { passphrase: weekPassphrase.value };
    resetWeek();
    buttons.forEach(button => { button.disabled = true; });
    message(weekFeedback, decrypt ? "Decrypting the weekly total…" : "Adding the week's ciphertexts…");
    try {
      const path = "/api/weekly/" + selectedWeek;
      const result = decrypt
        ? await request(path + "?include_trace=true", { method: "POST", body, needsSession: true })
        : await request(path + "/encrypted", { needsSession: true });
      if (account !== getSession() || selectedWeek !== weekDate.value) return;
      renderEncrypted(result);
      if (decrypt) {
        const total = stepsNumber.format(result.total);
        const average = result.average === null ? "—" : stepsNumber.format(result.average);
        byId("weekly-total").textContent = total;
        byId("weekly-average").textContent = average;
        if (result.days_logged) {
          resultTrace.replaceChildren(traceLine("Daily average", `${total} ÷ ${result.days_logged} = ${average}`));
        } else {
          blank(resultTrace, "No days were logged, so there is no daily average.");
        }
      }
      const status = decrypt ? "Weekly total decrypted." : "Encrypted total received. Enter your passphrase to decrypt it.";
      message(weekFeedback, result.days_logged ? status : "No steps have been logged for this week.");
    } catch (error) {
      if (account === getSession() && selectedWeek === weekDate.value) message(weekFeedback, error.message, true);
    } finally {
      buttons.forEach(button => { button.disabled = false; });
      if (decrypt) weekPassphrase.value = "";
    }
  }

  async function refreshKeys() {
    const account = getSession();
    if (!account) return;
    try {
      const data = await request("/api/keys", { needsSession: true });
      if (account !== getSession()) return;
      activeVersion = data.active_version;
      keyList.replaceChildren(...data.keys.map(key =>
        textElement("li", `Version ${key.version} · ${key.status}`, key.status)
      ));
      const options = data.keys.filter(key => key.status === "retired").map(key =>
        new Option("Revoke version " + key.version, String(key.version))
      );
      keySelect.replaceChildren(new Option("Rotate active key", "rotate"), ...options);
    } catch (error) {
      if (account === getSession()) message(keyFeedback, error.message, true);
    }
  }

  async function applyKeyChange(event) {
    event.preventDefault();
    const account = getSession();
    if (!account || !activeVersion) return;
    const button = byId("key-submit");
    button.disabled = true;
    keySelect.disabled = true;
    const body = { passphrase: keyPassphrase.value };
    const rotation = keySelect.value === "rotate";
    const action = rotation ? "rotate" : keySelect.value + "/revoke";
    if (rotation) {
      if (pendingRotation === null) pendingRotation = activeVersion;
      body.expected_version = pendingRotation;
    }
    message(keyFeedback, rotation ? "Creating and publishing a new key…" : "Revoking the retired key…");
    try {
      const data = await request("/api/keys/" + action, { method: "POST", body, needsSession: true });
      if (account !== getSession()) return;
      if (rotation) pendingRotation = null;
      await refreshKeys();
      if (account !== getSession()) return;
      message(keyFeedback, rotation ? `Key version ${data.active_version} is now active.` : `Key version ${data.version} revoked.`);
    } catch (error) {
      if (account !== getSession()) return;
      if (rotation && error.status === 409) {
        pendingRotation = null;
        await refreshKeys();
      }
      message(keyFeedback, error.message, true);
    } finally {
      button.disabled = false;
      keySelect.disabled = false;
      keyPassphrase.value = "";
    }
  }

  document.addEventListener("stride:session", event => {
    const account = event.detail;
    activeVersion = account?.active_version ?? null;
    pendingRotation = null;
    byId("keys-guest").hidden = Boolean(account);
    byId("keys-account").hidden = !account;
    stepPassphrase.value = "";
    weekPassphrase.value = "";
    keyPassphrase.value = "";
    stepCount.value = "";
    keyList.replaceChildren();
    blank(dailyTrace, "Log steps to see the ciphertext.");
    resetWeek();
    message(stepFeedback);
    message(keyFeedback);
    if (account) refreshKeys();
  });
  stepForm.addEventListener("submit", runSteps);
  weekForm.addEventListener("submit", event => { event.preventDefault(); runWeek(true); });
  byId("encrypted-week-button").addEventListener("click", () => runWeek(false));
  keyForm.addEventListener("submit", applyKeyChange);
}
