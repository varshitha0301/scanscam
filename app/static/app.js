(() => {
  const tabs = [...document.querySelectorAll("[data-analysis-tab]")];
  const typeInput = document.querySelector("#analysis-type");
  const emailInput = document.querySelector("#email-content");
  const urlInput = document.querySelector("#url-content");
  const sampleSelect = document.querySelector("#sample-select");
  const sampleRow = document.querySelector("#sample-row");
  const emailLabel = document.querySelector('label[for="email-content"]');
  const count = document.querySelector("#character-count");

  function setMode(mode) {
    if (!typeInput || !emailInput || !urlInput) return;
    const emailMode = mode === "email";
    typeInput.value = mode;
    emailInput.disabled = !emailMode;
    urlInput.disabled = emailMode;
    emailInput.closest(".analysis-panel").querySelector(".field-label").classList.toggle("is-hidden", !emailMode);
    emailInput.classList.toggle("is-hidden", !emailMode);
    urlInput.closest(".url-entry").classList.toggle("is-hidden", emailMode);
    sampleRow?.classList.toggle("is-hidden", !emailMode);
    emailLabel?.classList.toggle("is-hidden", !emailMode);
    tabs.forEach((tab) => {
      const selected = tab.dataset.analysisTab === mode;
      tab.classList.toggle("selected", selected);
      tab.setAttribute("aria-selected", String(selected));
    });
    updateCount();
  }

  function updateCount() {
    if (!count) return;
    const source = typeInput?.value === "url" ? urlInput : emailInput;
    const bytes = new TextEncoder().encode(source?.value || "").length;
    count.textContent = `${bytes.toLocaleString()} / 100 KB`;
    count.classList.toggle("count-warning", bytes > 95 * 1024);
  }

  tabs.forEach((tab) => tab.addEventListener("click", () => setMode(tab.dataset.analysisTab)));
  if (typeInput) setMode(typeInput.value || "email");
  emailInput?.addEventListener("input", updateCount);
  urlInput?.addEventListener("input", updateCount);

  sampleSelect?.addEventListener("change", async () => {
    if (!sampleSelect.value || !emailInput) return;
    try {
      const response = await fetch(`/sample/${encodeURIComponent(sampleSelect.value)}`);
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Unable to load sample.");
      emailInput.value = data.content;
      updateCount();
    } catch (error) {
      window.alert(error instanceof Error ? error.message : "Unable to load sample.");
    }
  });

  document.querySelector("#clear-input")?.addEventListener("click", () => {
    if (emailInput) emailInput.value = "";
    if (urlInput) urlInput.value = "";
    if (sampleSelect) sampleSelect.value = "";
    updateCount();
    (typeInput?.value === "url" ? urlInput : emailInput)?.focus();
  });

  function defang(value) {
    return value.replace(/^https:/i, "hxxps:").replace(/^http:/i, "hxxp:").replace(/\./g, "[.]");
  }

  const toggle = document.querySelector("#defang-toggle");
  toggle?.addEventListener("change", () => {
    document.querySelectorAll(".ioc-value[data-original]").forEach((element) => {
      const original = element.getAttribute("data-original") || "";
      element.textContent = toggle.checked ? defang(original) : original;
    });
  });

  const payload = document.querySelector("#analysis-payload");
  let analysisData = null;
  try {
    if (payload?.textContent) analysisData = JSON.parse(payload.textContent);
  } catch {
    analysisData = null;
  }
  document.querySelector("#copy-iocs")?.addEventListener("click", async (event) => {
    if (!analysisData) return;
    const values = Object.values(analysisData.iocs || {}).flat();
    const text = values.map((value) => toggle?.checked ? defang(value) : value).join("\n");
    const button = event.currentTarget;
    try {
      await navigator.clipboard.writeText(text || "No indicators extracted.");
      button.textContent = "Copied";
      window.setTimeout(() => { button.textContent = "Copy IOCs"; }, 1500);
    } catch {
      const temporary = document.createElement("textarea");
      temporary.value = text;
      document.body.append(temporary);
      temporary.select();
      document.execCommand("copy");
      temporary.remove();
      button.textContent = "Copied";
      window.setTimeout(() => { button.textContent = "Copy IOCs"; }, 1500);
    }
  });

  document.querySelector("#export-json")?.addEventListener("click", () => {
    if (!analysisData) return;
    const blob = new Blob([JSON.stringify(analysisData, null, 2)], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `phishlens-analysis-${analysisData.id}.json`;
    link.click();
    URL.revokeObjectURL(link.href);
  });

  const chartDataEl = document.querySelector("#dashboard-data");
  if (!chartDataEl) return;
  let chartData;
  try {
    chartData = JSON.parse(chartDataEl.textContent || "{}");
  } catch {
    return;
  }
  const colors = ["#42c6a5", "#eab45b", "#ef6d72"];
  const verdicts = chartData.verdicts || {};
  const values = [verdicts.Low || 0, verdicts.Suspicious || 0, verdicts["High Risk"] || 0];
  const doughnutCanvas = document.querySelector("#verdict-chart");
  if (doughnutCanvas && window.Chart) {
    new window.Chart(doughnutCanvas, {
      type: "doughnut",
      data: { labels: ["Low", "Suspicious", "High Risk"], datasets: [{ data: values, backgroundColor: colors, borderWidth: 0, hoverOffset: 5 }] },
      options: { responsive: true, maintainAspectRatio: false, cutout: "76%", plugins: { legend: { display: false }, tooltip: { backgroundColor: "#18232d", padding: 12 } } },
    });
  } else {
    const fallback = document.querySelector("#verdict-fallback");
    if (fallback) {
      const total = values.reduce((sum, value) => sum + value, 0);
      let offset = 0;
      const arcs = values.map((value, index) => {
        const portion = total ? value / total : index === 0 ? 1 : 0;
        const dash = `${(portion * 251.2).toFixed(2)} ${(251.2 - portion * 251.2).toFixed(2)}`;
        const circle = `<circle cx="55" cy="55" r="40" fill="none" stroke="${colors[index]}" stroke-width="10" stroke-dasharray="${dash}" stroke-dashoffset="${-offset}"/>`;
        offset += portion * 251.2;
        return circle;
      }).join("");
      fallback.innerHTML = `<svg viewBox="0 0 110 110" role="img" aria-label="Verdict breakdown">${arcs}</svg>`;
    }
  }
  const trendCanvas = document.querySelector("#trend-chart");
  const trend = chartData.trend || [];
  if (trendCanvas && window.Chart) {
    new window.Chart(trendCanvas, {
      type: "line",
      data: {
        labels: trend.map((item) => item.day),
        datasets: [{ data: trend.map((item) => item.count), borderColor: "#61cdb2", backgroundColor: "rgba(97,205,178,.12)", fill: true, tension: 0.35, pointRadius: 3, pointBackgroundColor: "#61cdb2" }],
      },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { grid: { display: false }, ticks: { color: "#8494a1", maxTicksLimit: 7 } }, y: { beginAtZero: true, ticks: { precision: 0, color: "#8494a1" }, grid: { color: "rgba(160,180,195,.1)" } } } },
    });
  } else {
    const fallback = document.querySelector("#trend-fallback");
    if (fallback && trend.length) {
      const max = Math.max(1, ...trend.map((item) => item.count));
      const width = 620, height = 170, pad = 15;
      const points = trend.map((item, index) => `${pad + index * (width - pad * 2) / Math.max(1, trend.length - 1)},${height - pad - item.count * (height - pad * 2) / max}`).join(" ");
      fallback.innerHTML = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Analyses per day"><polyline points="${points}" fill="none" stroke="#61cdb2" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>${points.split(" ").map((point) => { const [x, y] = point.split(","); return `<circle cx="${x}" cy="${y}" r="4" fill="#61cdb2"/>`; }).join("")}</svg>`;
    }
  }
})();
