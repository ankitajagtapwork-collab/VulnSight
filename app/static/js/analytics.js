(function () {
  "use strict";
  const el = document.getElementById("analytics-data");
  if (!el || !window.Chart) return;
  const d = JSON.parse(el.textContent);
  Chart.defaults.color = "#8fa0c4";
  Chart.defaults.borderColor = "rgba(143,160,196,.15)";
  Chart.defaults.font.family = "Inter, sans-serif";
  const colours = ["#ef4444", "#f97316", "#eab308", "#3b82f6", "#94a3b8"];
  const nice = s => s.charAt(0) + s.slice(1).toLowerCase();
  const base = { responsive: true, maintainAspectRatio: false };
  const make = (id, cfg) => { const c = document.getElementById(id); if (c) new Chart(c, cfg); };
  const intAxis = { beginAtZero: true, ticks: { precision: 0 } };

  make("aSev", { type: "doughnut",
    data: { labels: d.severity_labels.map(nice), datasets: [{ data: d.severity_values, backgroundColor: colours, borderWidth: 0 }] },
    options: { ...base, cutout: "62%", plugins: { legend: { position: "bottom" } } } });

  make("aSites", { type: "bar",
    data: { labels: d.site_labels, datasets: d.severity_labels.map((s, i) => ({
      label: nice(s), data: d.site_stacked[s], backgroundColor: colours[i], borderRadius: 4 })) },
    options: { ...base, scales: { x: { stacked: true }, y: { stacked: true, ...intAxis } } } });

  make("aScore", { type: "bar",
    data: { labels: d.score_labels, datasets: [{ label: "Security score", data: d.score_values,
      backgroundColor: d.score_values.map(v => v >= 80 ? "#22c55e" : v >= 60 ? "#eab308" : "#ef4444"), borderRadius: 6 }] },
    options: { ...base, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, max: 100 } } } });

  make("aTrend", { type: "line",
    data: { labels: d.trend_labels, datasets: [
      { label: "Findings", data: d.trend_findings, borderColor: "#3b82f6", tension: .3, yAxisID: "y" },
      { label: "Overall risk", data: d.trend_risk, borderColor: "#f97316", tension: .3, yAxisID: "y1" }] },
    options: { ...base, scales: { y: intAxis, y1: { beginAtZero: true, position: "right", grid: { drawOnChartArea: false } } } } });

  make("aCommon", { type: "bar",
    data: { labels: d.common_labels, datasets: [{ data: d.common_values, backgroundColor: "#8b5cf6", borderRadius: 4 }] },
    options: { ...base, indexAxis: "y", plugins: { legend: { display: false } }, scales: { x: intAxis } } });

  make("aWeek", { type: "bar",
    data: { labels: d.week_labels, datasets: [{ label: "Scans", data: d.week_values, backgroundColor: "#3b82f6", borderRadius: 4 }] },
    options: { ...base, plugins: { legend: { display: false } }, scales: { y: intAxis } } });
})();