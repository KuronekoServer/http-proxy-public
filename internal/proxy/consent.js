// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

(() => {
  "use strict";
  const form = document.querySelector("form");
  const button = form.querySelector("button");
  const status = form.querySelector("[role=status]");
  const en = document.documentElement.lang === "en";

  // SHA-256 for the ASCII challenge and decimal counter. The first 64
  // bytes never change, so only the final block needs work on each try.
  const k = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  const w = new Uint32Array(64);
  const rotate = (x, n) => (x >>> n) | (x << (32 - n));
  function block(state, text, last) {
    w.fill(0, 0, 16);
    for (let i = 0; i < text.length; i++) {
      w[i >> 2] |= text.charCodeAt(i) << (24 - 8 * (i % 4));
    }
    if (last) {
      w[text.length >> 2] |= 128 << (24 - 8 * (text.length % 4));
      w[15] = (64 + text.length) * 8;
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      w[i] = w[i - 16] + (rotate(x, 7) ^ rotate(x, 18) ^ (x >>> 3)) +
        w[i - 7] + (rotate(y, 17) ^ rotate(y, 19) ^ (y >>> 10));
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let i = 0; i < 64; i++) {
      const t = h + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) +
        ((e & f) ^ (~e & g)) + k[i] + w[i];
      const u = (rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
      h = g; g = f; f = e; e = (d + t) | 0;
      d = c; c = b; b = a; a = (t + u) | 0;
    }
    if (last) return (state[0] + a) >>> 0;
    return [a, b, c, d, e, f, g, h].map((v, i) => (v + state[i]) | 0);
  }

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    status.textContent = en ? "Checking…" : "確認中…";
    try {
      const token = form.elements.challenge.value;
      const state = block([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], token.slice(0, 64), false);
      const tail = token.slice(64) + ":";
      const limit = 2 ** (32 - Number(form.dataset.difficulty));
      const start = performance.now();
      let next = start + 500;
      let n = 0;
      while (performance.now() - start < 600000) {
        const end = performance.now() + 12;
        do {
          if (block(state, tail + n, true) < limit) {
            form.elements.counter.value = String(n);
            status.textContent = en ? "Submitting…" : "送信中…";
            form.submit();
            return;
          }
          n++;
        } while (performance.now() < end);
        if (performance.now() >= next) {
          status.textContent = en ? "Checking… " + n + " attempts" : "確認中… " + n + " 回";
          next = performance.now() + 500;
        }
        await new Promise(resolve => setTimeout(resolve, 0));
      }
    } catch {
      // Computation or submission failed. Offer the same recovery as expiry.
    }
    status.textContent = en ? "Please reload this page and try again." : "ページを再読み込みして、もう一度お試しください。";
    button.disabled = false;
  });
})();
