// Security rule for this page: everything from the API is shown with textContent, never innerHTML.
// The subject, quotes and AI text come from a possibly malicious email.

const MAX_BYTES = 5 * 1024 * 1024;
const AI_MARKER = "AI explanation (interpretation, not verified evidence):";
const AI_UNAVAILABLE = "AI review unavailable: this result uses Java checks only.";

const FRIENDLY = {
  DMARC_FAIL: "The sender's domain failed its own anti-spoofing policy (DMARC)",
  SPF_FAIL: "The sending server is not authorized by the sender's domain (SPF)",
  DKIM_FAIL: "The email's digital signature is invalid (DKIM)",
  URL_SHORTENER: "A link uses a URL shortener that hides where it goes",
  IP_AS_HOST: "A link points to a bare IP address instead of a domain",
  PUNYCODE_DOMAIN: "A link's domain uses look-alike characters (punycode)",
  REPLY_TO_MISMATCH: "Replies go to a different domain than the sender's",
  RETURN_PATH_MISMATCH: "Bounced emails go to a different domain than the sender's",
  DISPLAY_NAME_SPOOFING: "The sender's name pretends to be someone else",
  LINK_TEXT_MISMATCH: "A link's text doesn't match where it really goes",
  YOUNG_DOMAIN: "The investigated domain was registered very recently",
  MALICIOUS_REPUTATION: "Security vendors flag the investigated domain as malicious",
  CREDENTIAL_REQUEST: "The email asks for a password or a login",
  PAYMENT_REQUEST: "The email asks for a payment or bank details",
  BRAND_IMPERSONATION: "The email pretends to come from a known brand",
};

const DISCARD_REASONS = {
  TOO_MANY_FINDINGS: "too many suggestions",
  UNKNOWN_CODE: "unknown code",
  NOT_AN_AI_CODE: "this code is reserved for Java",
  UNKNOWN_TOOL_CALL: "points to evidence that doesn't exist",
  NO_EVIDENCE: "no evidence given",
  WRONG_EVIDENCE_SOURCE: "wrong kind of evidence",
  QUOTE_TOO_SHORT: "quote too short",
  QUOTE_NOT_FOUND: "the quote is not in the evidence",
};

const $ = (id) => document.getElementById(id);

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function setStatus(message, isError = false) {
  $("status").textContent = message;
  $("status").className = isError ? "status-error" : "status";
}

// The backend stores errors as "ExceptionType: message"; the exception type means nothing to the user
function readableError(text) {
  if (!text) return "unknown error";
  // Also removes chained causes, e.g. "UncheckedIOException: java.net.ConnectException: ..."
  const message = text.replace(/^([\w$.]*(Exception|Error): )+/, "").trim();
  return /^[\w$.]*(Exception|Error)$/.test(message) ? "unknown error" : message;
}

function pretty(text) {
  if (text === null || text === undefined) return "";
  try { return JSON.stringify(JSON.parse(text), null, 2); } catch { return String(text); }
}

async function analyze() {
  const apiKey = $("apiKey").value.trim();
  const file = $("emlFile").files[0];

  if (!apiKey) return setStatus("Please enter the API key.", true);
  if (!file) return setStatus("Please choose an .eml file.", true);
  if (!file.name.toLowerCase().endsWith(".eml")) return setStatus("The file must end in .eml.", true);
  if (file.size > MAX_BYTES) return setStatus("The file is too large (max 5 MB).", true);

  const form = new FormData();
  form.append("file", file);

  $("analyzeBtn").disabled = true;
  $("result").hidden = true;
  $("analyzeBtn").textContent = "Analyzing…";
  setStatus("Analyzing… this can take up to a minute.");

  try {
    const response = await fetch("/api/analyses", {
      method: "POST",
      headers: { "X-API-Key": apiKey },
      body: form,
    });

    if (response.status === 401) throw new Error("The API key is missing or wrong.");
    if (response.status === 413) throw new Error("The file is too large (max 5 MB).");

    let data = null;
    try { data = await response.json(); } catch { /* no JSON body */ }

    if (!response.ok) {
      throw new Error((data && (data.detail || data.title)) || `The server answered with an error (${response.status}).`);
    }
    if (data.status === "FAILED") {
      throw new Error("The analysis could not finish: " + readableError(data.error));
    }

    render(data);
    setStatus("");
  } catch (error) {
    const message = error instanceof TypeError ? "Could not reach the server." : error.message;
    setStatus(message, true);
  } finally {
    $("analyzeBtn").disabled = false;
    $("analyzeBtn").textContent = "Analyze";
  }
}

function render(data) {
  const findings = data.findings || {};
  const level = data.riskLevel || "INCONCLUSIVE";
  // INCONCLUSIVE has no score (null): showing 0 would read as "safe"
  const score = data.riskScore;
  const hasScore = score !== null && score !== undefined;

  // Verdict and gauge
  $("level").textContent = level;
  $("level").className = "badge badge-" + level;
  $("scoreText").textContent = hasScore
    ? `Risk score: ${score} / 100`
    : "No score: a critical check could not run.";
  $("barFill").style.width = (hasScore ? Math.max(0, Math.min(100, score)) : 0) + "%";
  $("barFill").className = "bar-fill fill-" + level;
  $("floorText").textContent = findings.floorReason ? "Raised to the minimum for: " + findings.floorReason : "";

  const limitations = findings.limitations || [];
  $("coverageText").textContent = data.coverage === "FULL"
    ? "All applicable checks ran."
    : "Some checks could not run: " + limitations.join("; ");
  $("subjectText").textContent = data.subject ? "Subject: " + data.subject : "";

  // Why? One card per code: the score counts each code once, even if it was found several times
  const groups = new Map();
  for (const finding of findings.valid || []) {
    if (!groups.has(finding.code)) groups.set(finding.code, { ...finding, evidence: [] });
    const evidence = finding.quote ? `Quote: “${finding.quote}”` : (finding.detail || "");
    if (evidence) groups.get(finding.code).evidence.push(evidence);
  }
  const grouped = [...groups.values()].sort((a, b) =>
    Math.max(b.floor || 0, b.points || 0) - Math.max(a.floor || 0, a.points || 0));

  const reasons = $("reasons");
  reasons.replaceChildren();
  for (const group of grouped) {
    const isAi = group.source === "AI";
    const item = el("li", null, isAi ? "reason-ai" : "reason");
    const points = group.floor > 0 ? `minimum ${group.floor}` : `+${group.points}`;
    const head = el("div", null, "reason-head");
    head.append(el("span", FRIENDLY[group.code] || group.code, "reason-title"));
    head.append(el("span", points, "reason-points"));
    item.append(head);

    const meta = el("div", null, "reason-meta");
    meta.append(el("span", isAi ? "AI" : "Java", isAi ? "tag-ai" : "tag-java"));
    if (group.evidence.length === 1) {
      meta.append(el("span", group.evidence[0]));
    } else if (group.evidence.length > 1) {
      meta.append(el("span", `Found ${group.evidence.length} times (counted once):`));
    }
    item.append(meta);

    if (group.evidence.length > 1) {
      const list = el("ul", null, "evidence");
      for (const evidence of group.evidence) list.append(el("li", evidence));
      item.append(list);
    }
    reasons.append(item);
  }
  $("noReasons").hidden = grouped.length > 0;
  $("breakdown").textContent = grouped.length > 0
    ? `Points: ${findings.systemPoints ?? 0} from Java checks, ${findings.aiPoints ?? 0} from the AI (capped at 15).`
    : "";

  // Summary: the Java part and the AI part are stored together, split them for the page
  const summary = data.summary || "";
  // Without the marker, the backend may have appended the "unavailable" sentence to the Java part
  const cut = summary.indexOf(AI_MARKER);
  const aiUnavailable = cut < 0 && summary.includes(AI_UNAVAILABLE);
  const javaPart = cut >= 0 ? summary.slice(0, cut) : summary.replace(AI_UNAVAILABLE, "");
  $("javaSummary").textContent = javaPart.trim();
  $("aiExplanation").textContent = cut >= 0
    ? summary.slice(cut + AI_MARKER.length).trim()
    : (aiUnavailable ? AI_UNAVAILABLE : "The AI gave no explanation for this email.");

  // Rejected AI suggestions
  const discarded = findings.discarded || [];
  $("discardedBox").hidden = discarded.length === 0;
  $("discardedCount").textContent = discarded.length;
  const discardedList = $("discarded");
  discardedList.replaceChildren();
  for (const d of discarded) {
    discardedList.append(el("li", `${d.code}: ${DISCARD_REASONS[d.reason] || d.reason}`));
  }

  // Technical evidence
  const tools = $("toolCalls");
  tools.replaceChildren();
  for (const call of data.toolCalls || []) {
    const box = el("div", null, "tool");
    const head = el("div", null, "tool-head");
    head.append(el("span", call.toolName, "tool-name"));
    head.append(el("span", call.success ? "✓" : "✗", call.success ? "ok" : "fail"));
    head.append(el("span", `#${call.id} · ${call.durationMs} ms`, "note"));
    box.append(head);
    if (call.error) box.append(el("p", readableError(call.error), "fail"));
    if (call.input) box.append(el("pre", "input: " + pretty(call.input), "code"));
    if (call.output) box.append(el("pre", pretty(call.output), "code"));
    tools.append(box);
  }

  $("result").hidden = false;
}

$("analyzeBtn").addEventListener("click", analyze);
