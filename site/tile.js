// Every address has a tile of its own, drawn from the key it stands for. Two people can
// compare tiles at a glance; the full address is still what counts.
"use strict";

const TILE_COLOURS = [
  ["#15348a", "#ffffff", "#0e8f8c", "#c63a22"],
  ["#ffffff", "#15348a", "#c63a22", "#0e8f8c"],
  ["#0e8f8c", "#ffffff", "#15348a", "#f0b429"],
  ["#0d2257", "#7fd1cd", "#ffffff", "#c63a22"],
  ["#e9f3f3", "#0e8f8c", "#15348a", "#c63a22"],
  ["#c63a22", "#ffffff", "#0d2257", "#f6c9bf"],
  ["#1c4fc4", "#dbe6ff", "#0d2257", "#ffffff"],
  ["#dbe6ff", "#c63a22", "#15348a", "#0e8f8c"],
];

function tile(address, size) {
  const letters = "abcdefghijklmnopqrstuvwxyz234567";
  const seed = [...String(address).replace(/^room:/, "").toLowerCase()].map((c) => {
    const i = letters.indexOf(c);
    return i < 0 ? c.charCodeAt(0) % 32 : i;
  });
  const n = (i) => seed[i % seed.length] ?? 0;
  const [ground, first, second, third] = TILE_COLOURS[n(0) % 8];
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "-50 -50 100 100");
  svg.setAttribute("width", size);
  svg.setAttribute("height", size);
  svg.setAttribute("aria-hidden", "true");
  svg.classList.add("tile");
  const add = (name, attributes) => {
    const e = document.createElementNS(NS, name);
    for (const [k, v] of Object.entries(attributes)) e.setAttribute(k, v);
    svg.append(e);
  };
  const ring = (count, path, fill, turn) => {
    for (let i = 0; i < count; i++) {
      add("path", { d: path, fill, transform: `rotate(${turn + (360 / count) * i})` });
    }
  };
  add("rect", { x: -50, y: -50, width: 100, height: 100, fill: ground });
  // Corners, so that the tiles look right next to each other.
  const corner = 12 + (n(1) % 5) * 3;
  for (const [x, y] of [[-50, -50], [50, -50], [-50, 50], [50, 50]]) {
    if (n(2) % 2) add("circle", { cx: x, cy: y, r: corner, fill: second });
    else add("path", { d: `M${x} ${y - corner}L${x + corner} ${y}L${x} ${y + corner}L${x - corner} ${y}Z`, fill: second });
  }
  // Outer petals, inner petals, heart.
  const long = 34 + (n(3) % 5) * 2.5;
  const wide = 6 + (n(4) % 6) * 1.6;
  const belly = 0.35 + (n(5) % 5) * 0.1;
  const petal = (l, w, b) => `M0 0C${w} ${-l * b} ${w} ${-l * 0.8} 0 ${-l}C${-w} ${-l * 0.8} ${-w} ${-l * b} 0 0Z`;
  const shapes = [
    petal(long, wide * 1.5, belly),
    `M0 0L${wide} ${-long * belly}L0 ${-long}L${-wide} ${-long * belly}Z`,
    `M${-wide * 0.8} 0L${-wide * 0.8} ${-long * 0.8}L0 ${-long}L${wide * 0.8} ${-long * 0.8}L${wide * 0.8} 0Z`,
  ];
  ring(8, shapes[n(6) % 3], first, (n(7) % 2) * 22.5);
  const short = 15 + (n(8) % 6) * 2;
  ring(8, n(9) % 2 ? petal(short, 7, 0.5) : `M0 0L5 ${-short * 0.55}L0 ${-short}L-5 ${-short * 0.55}Z`, second, (n(10) % 2) * 22.5);
  const far = long * (0.62 + (n(11) % 4) * 0.07);
  ring(8, `M0 ${-far - 3.2}A3.2 3.2 0 1 1 0 ${-far + 3.2}A3.2 3.2 0 1 1 0 ${-far - 3.2}`, third, (n(12) % 2) * 22.5);
  add("circle", { r: 5 + (n(13) % 4), fill: third });
  if (n(14) % 2) add("circle", { r: 2.6, fill: ground });
  return svg;
}
