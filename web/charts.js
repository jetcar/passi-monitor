// Lightweight interactive SVG time-series chart renderer (zero external deps)

(function () {
  const tooltip = document.getElementById("chart-tooltip");

  function formatTime(ts, spanSec) {
    const d = new Date(ts * 1000);
    if (spanSec > 2 * 86400) {
      return d.toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit" }) + " " +
        d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
    }
    return d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
  }

  function renderLineChart(containerId, legendId, points, series, opts = {}) {
    const el = document.getElementById(containerId);
    if (!el) return;
    if (legendId) {
      const leg = document.getElementById(legendId);
      if (leg) {
        leg.innerHTML = series
          .map(
            (s) =>
              `<span class="legend-item"><span class="legend-swatch" style="background:${s.color}"></span>${s.label}</span>`
          )
          .join("");
      }
    }

    if (!points || points.length < 2) {
      el.innerHTML = `<div class="chart-empty">Накапливаем данные...</div>`;
      return;
    }

    const W = 560;
    const H = 210;
    const padL = 48;
    const padR = 14;
    const padT = 12;
    const padB = 26;
    const innerW = W - padL - padR;
    const innerH = H - padT - padB;

    const minT = points[0].ts;
    const maxT = points[points.length - 1].ts;
    const spanT = Math.max(maxT - minT, 1);

    let maxY = opts.minMaxY || 1;
    for (const p of points) {
      for (const s of series) {
        const v = Number(s.get(p)) || 0;
        if (v > maxY) maxY = v;
      }
    }
    if (opts.maxY != null) maxY = Math.max(opts.maxY, maxY);
    else maxY = maxY * 1.12;
    if (maxY <= 0) maxY = 1;

    const xOf = (ts) => padL + ((ts - minT) / spanT) * innerW;
    const yOf = (val) => padT + innerH - (Math.max(0, val) / maxY) * innerH;
    const fmtY = opts.fmtY || ((v) => (v >= 100 ? v.toFixed(0) : v.toFixed(1)));

    let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="100%" preserveAspectRatio="none">`;
    // Horizontal gridlines
    for (let i = 0; i <= 4; i++) {
      const val = (maxY * i) / 4;
      const y = yOf(val);
      svg += `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="#243047" stroke-width="1" />`;
      svg += `<text x="${padL - 6}" y="${(y + 3).toFixed(1)}" text-anchor="end" fill="#8b9bb4" font-size="10">${fmtY(val)}</text>`;
    }
    // X axis labels
    for (let i = 0; i <= 3; i++) {
      const ts = minT + (spanT * i) / 3;
      const x = xOf(ts);
      svg += `<text x="${x.toFixed(1)}" y="${H - 6}" text-anchor="middle" fill="#8b9bb4" font-size="10">${formatTime(ts, spanT)}</text>`;
    }

    // Series paths
    for (const s of series) {
      let d = "";
      for (let i = 0; i < points.length; i++) {
        const x = xOf(points[i].ts).toFixed(1);
        const y = yOf(Number(s.get(points[i])) || 0).toFixed(1);
        d += (i === 0 ? "M" : "L") + x + "," + y;
      }
      if (s.fill) {
        const area = `${d} L${xOf(maxT).toFixed(1)},${(padT + innerH).toFixed(1)} L${xOf(minT).toFixed(1)},${(padT + innerH).toFixed(1)} Z`;
        svg += `<path d="${area}" fill="${s.color}" fill-opacity="0.14" />`;
      }
      svg += `<path d="${d}" fill="none" stroke="${s.color}" stroke-width="1.8" vector-effect="non-scaling-stroke" />`;
    }

    svg += `<line class="hover-line" x1="0" y1="${padT}" x2="0" y2="${padT + innerH}" stroke="#94a3b8" stroke-dasharray="3 3" stroke-width="1" visibility="hidden" />`;
    svg += `<rect class="hover-capture" x="${padL}" y="${padT}" width="${innerW}" height="${innerH}" fill="transparent" />`;
    svg += `</svg>`;
    el.innerHTML = svg;

    const svgEl = el.querySelector("svg");
    const capture = svgEl.querySelector(".hover-capture");
    const hoverLine = svgEl.querySelector(".hover-line");

    capture.addEventListener("mousemove", (ev) => {
      const rect = svgEl.getBoundingClientRect();
      const relX = ((ev.clientX - rect.left) / rect.width) * W;
      const frac = Math.max(0, Math.min(1, (relX - padL) / innerW));
      const targetTs = minT + frac * spanT;
      let best = points[0];
      let bestDist = Infinity;
      for (const p of points) {
        const dist = Math.abs(p.ts - targetTs);
        if (dist < bestDist) {
          bestDist = dist;
          best = p;
        }
      }
      const x = xOf(best.ts);
      hoverLine.setAttribute("x1", x.toFixed(1));
      hoverLine.setAttribute("x2", x.toFixed(1));
      hoverLine.setAttribute("visibility", "visible");

      const lines = series.map(
        (s) =>
          `<div><span class="legend-swatch" style="background:${s.color};margin-right:6px"></span>${s.label}: <b>${fmtY(Number(s.get(best)) || 0)}${opts.unit || ""}</b></div>`
      );
      tooltip.innerHTML = `<div style="color:#8b9bb4;margin-bottom:4px">${new Date(best.ts * 1000).toLocaleString("ru-RU")}</div>${lines.join("")}`;
      tooltip.classList.remove("hidden");
      tooltip.style.left = Math.min(ev.clientX + 14, window.innerWidth - 220) + "px";
      tooltip.style.top = Math.max(10, ev.clientY - 10) + "px";
    });

    capture.addEventListener("mouseleave", () => {
      hoverLine.setAttribute("visibility", "hidden");
      tooltip.classList.add("hidden");
    });
  }

  window.PassiCharts = { renderLineChart };
})();
