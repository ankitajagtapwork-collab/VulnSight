(function () {
  "use strict";
  const csrf = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";

  document.querySelectorAll(".toast").forEach(el => new bootstrap.Toast(el, { delay: 6000 }).show());

  document.querySelectorAll("form[data-confirm]").forEach(f =>
    f.addEventListener("submit", e => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));

  const toggle = document.getElementById("sidebarToggle");
  if (toggle) toggle.addEventListener("click", () => document.body.classList.toggle("sidebar-open"));

  /* ---------- Dashboard charts ---------- */
  const dataEl = document.getElementById("dash-data");
  if (dataEl && window.Chart) {
    const d = JSON.parse(dataEl.textContent);
    Chart.defaults.color = "#8fa0c4";
    Chart.defaults.borderColor = "rgba(143,160,196,.15)";
    Chart.defaults.font.family = "Inter, sans-serif";
    const colours = ["#ef4444", "#f97316", "#eab308", "#3b82f6", "#94a3b8"];
    const labels = d.severity_labels.map(s => s.charAt(0) + s.slice(1).toLowerCase());
    const make = (id, cfg) => { const el = document.getElementById(id); if (el) new Chart(el, cfg); };
    const base = { responsive: true, maintainAspectRatio: false };

    make("sevPie", { type: "doughnut",
      data: { labels, datasets: [{ data: d.severity_values, backgroundColor: colours, borderWidth: 0 }] },
      options: { ...base, cutout: "62%", plugins: { legend: { position: "bottom" } } } });
    make("sevBar", { type: "bar",
      data: { labels, datasets: [{ data: d.severity_values, backgroundColor: colours, borderRadius: 6 }] },
      options: { ...base, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } } });
    make("scanHistory", { type: "line",
      data: { labels: d.history_labels, datasets: [{ label: "Scans", data: d.history_values, borderColor: "#8b5cf6",
        backgroundColor: "rgba(139,92,246,.2)", fill: true, tension: .35 }] },
      options: { ...base, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } } });
    make("trendChart", { type: "line",
      data: { labels: d.trend_labels, datasets: [
        { label: "Findings", data: d.trend_findings, borderColor: "#3b82f6", tension: .3, yAxisID: "y" },
        { label: "Overall risk", data: d.trend_risk, borderColor: "#f97316", tension: .3, yAxisID: "y1" }] },
      options: { ...base, scales: { y: { beginAtZero: true, ticks: { precision: 0 } },
        y1: { beginAtZero: true, position: "right", grid: { drawOnChartArea: false } } } } });
  }

  /* ---------- Scan form with progress overlay ---------- */
  const form = document.getElementById("scanForm");
  if (form) {
    const overlay = document.getElementById("scanOverlay");
    const steps = overlay.querySelectorAll("[data-step]");
    const errBox = document.getElementById("scanError");
    const targetSel = document.getElementById("targetSelect");
    const urlInput = document.getElementById("urlInput");
    const confirmBox = document.getElementById("confirmAuth");
    const confirmWrap = document.getElementById("confirmWrap");

    function syncMode() {
      const useTarget = !!(targetSel && targetSel.value);
      urlInput.disabled = useTarget;
      confirmWrap.classList.toggle("d-none", useTarget);
    }
    if (targetSel) targetSel.addEventListener("change", syncMode);
    syncMode();

    const setStep = n => steps.forEach((s, i) => {
      s.classList.toggle("done", i < n);
      s.classList.toggle("active", i === n);
    });
    const showError = msg => { errBox.textContent = msg; errBox.classList.remove("d-none"); };

    form.addEventListener("submit", async e => {
      e.preventDefault();
      errBox.classList.add("d-none");
      const payload = {
        profile: form.elements["profile"].value,
        target_id: targetSel ? targetSel.value : "",
        url: urlInput.value,
        confirm_authorised: confirmBox.checked
      };
      if (!payload.target_id && !payload.url.trim()) return showError("Please enter a website URL.");
      if (!payload.target_id && !payload.confirm_authorised)
        return showError("Please confirm that you own this website or have permission to test it.");

      overlay.classList.remove("d-none");
      let i = 0; setStep(0);
      const timer = setInterval(() => { if (i < steps.length - 1) setStep(++i); }, 1400);
      try {
        const r = await fetch(form.dataset.runUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRFToken": csrf },
          body: JSON.stringify(payload)
        });
        const data = await r.json().catch(() => ({}));
        clearInterval(timer);
        if (r.ok && data.redirect) {
          setStep(steps.length);
          setTimeout(() => { window.location = data.redirect; }, 400);
        } else {
          overlay.classList.add("d-none");
          showError(data.error || "The scan could not be started.");
        }
      } catch (err) {
        clearInterval(timer);
        overlay.classList.add("d-none");
        showError("Network error while running the scan. Please try again.");
      }
    });
  }
})();