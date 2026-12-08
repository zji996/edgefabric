/* Minimal zero-dependency ISO/IEC 18004 QR Code SVG generator (Byte mode, ECC-L, V1-V15).
 * Runs 100% locally in the browser; never sends secrets to any external API.
 */
(function (global) {
  'use strict';

  // [totalDataCW, ecCWPerBlock, g1Blocks, g1DataCW, g2Blocks, g2DataCW]
  var VER_TABLE = [
    null,
    [19, 7, 1, 19, 0, 0],
    [34, 10, 1, 34, 0, 0],
    [55, 15, 1, 55, 0, 0],
    [80, 20, 1, 80, 0, 0],
    [108, 26, 1, 108, 0, 0],
    [136, 18, 2, 68, 0, 0],
    [156, 20, 2, 78, 0, 0],
    [194, 24, 2, 97, 0, 0],
    [232, 30, 2, 116, 0, 0],
    [274, 18, 2, 68, 2, 69],
    [324, 20, 4, 81, 0, 0],
    [370, 24, 2, 92, 2, 93],
    [428, 26, 4, 107, 0, 0],
    [461, 30, 3, 115, 1, 116],
    [523, 22, 5, 87, 1, 88]
  ];

  var ALIGN_POS = [
    null,
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
    [6, 30, 54],
    [6, 32, 58],
    [6, 34, 62],
    [6, 26, 46, 66],
    [6, 26, 48, 70]
  ];

  // GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
  var GF_EXP = new Uint8Array(512);
  var GF_LOG = new Uint8Array(256);
  (function initGF() {
    var x = 1;
    for (var i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (var j = 255; j < 512; j++) {
      GF_EXP[j] = GF_EXP[j - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    var poly = [1];
    for (var i = 0; i < degree; i++) {
      var next = new Array(poly.length + 1).fill(0);
      var factor = GF_EXP[i];
      for (var j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsCompute(data, ecCount) {
    var gen = rsGeneratorPoly(ecCount);
    var rem = new Uint8Array(ecCount);
    for (var i = 0; i < data.length; i++) {
      var factor = data[i] ^ rem[0];
      for (var j = 0; j < ecCount - 1; j++) {
        rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
      }
      rem[ecCount - 1] = gfMul(gen[ecCount], factor);
    }
    return rem;
  }

  function utf8Bytes(str) {
    if (typeof TextEncoder !== 'undefined') {
      return Array.from(new TextEncoder().encode(str));
    }
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return out;
  }

  function chooseVersion(byteLen) {
    for (var v = 1; v < VER_TABLE.length; v++) {
      var countBits = v <= 9 ? 8 : 16;
      var neededBits = 4 + countBits + byteLen * 8;
      if (neededBits <= VER_TABLE[v][0] * 8) return v;
    }
    return -1;
  }

  function encodeData(bytes, version) {
    var info = VER_TABLE[version];
    var totalDataCW = info[0];
    var bits = [];
    function pushBits(val, len) {
      for (var i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
    }

    pushBits(0x4, 4); // Byte mode
    pushBits(bytes.length, version <= 9 ? 8 : 16);
    for (var i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);

    var maxBits = totalDataCW * 8;
    var term = Math.min(4, maxBits - bits.length);
    for (var t = 0; t < term; t++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);

    var cw = [];
    for (var b = 0; b < bits.length; b += 8) {
      var v = 0;
      for (var k = 0; k < 8; k++) v = (v << 1) | bits[b + k];
      cw.push(v);
    }
    var padBytes = [0xec, 0x11];
    var p = 0;
    while (cw.length < totalDataCW) {
      cw.push(padBytes[p & 1]);
      p++;
    }

    // Split into blocks and compute RS ECC
    var ecPerBlock = info[1];
    var blocks = [];
    var ecs = [];
    var offset = 0;
    for (var g1 = 0; g1 < info[2]; g1++) {
      var slice1 = cw.slice(offset, offset + info[3]);
      offset += info[3];
      blocks.push(slice1);
      ecs.push(rsCompute(slice1, ecPerBlock));
    }
    for (var g2 = 0; g2 < info[4]; g2++) {
      var slice2 = cw.slice(offset, offset + info[5]);
      offset += info[5];
      blocks.push(slice2);
      ecs.push(rsCompute(slice2, ecPerBlock));
    }

    // Interleave data then ECC
    var result = [];
    var maxDataLen = Math.max(info[3], info[5]);
    for (var d = 0; d < maxDataLen; d++) {
      for (var bi = 0; bi < blocks.length; bi++) {
        if (d < blocks[bi].length) result.push(blocks[bi][d]);
      }
    }
    for (var e = 0; e < ecPerBlock; e++) {
      for (var ei = 0; ei < ecs.length; ei++) {
        result.push(ecs[ei][e]);
      }
    }
    return result;
  }

  function formatInfoBits(mask) {
    // ECC-L = 01 (binary)
    var data = (0x1 << 3) | (mask & 0x7);
    var rem = data;
    for (var i = 0; i < 10; i++) {
      rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function versionInfoBits(version) {
    var rem = version;
    for (var i = 0; i < 12; i++) {
      rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
    }
    return (version << 12) | rem;
  }

  function makeMatrix(version, codewords) {
    var size = version * 4 + 17;
    var mod = [];
    var isFunc = [];
    for (var r = 0; r < size; r++) {
      mod.push(new Uint8Array(size));
      isFunc.push(new Uint8Array(size));
    }

    function setFunc(r, c, dark) {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      mod[r][c] = dark ? 1 : 0;
      isFunc[r][c] = 1;
    }

    function drawFinder(top, left) {
      for (var dr = -1; dr <= 7; dr++) {
        for (var dc = -1; dc <= 7; dc++) {
          var rr = top + dr;
          var cc = left + dc;
          if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
          var dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
          var dark = dist !== 2 && dist !== 4;
          setFunc(rr, cc, dark);
        }
      }
    }

    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (var i = 8; i < size - 8; i++) {
      setFunc(6, i, i % 2 === 0);
      setFunc(i, 6, i % 2 === 0);
    }

    // Alignment patterns
    var pos = ALIGN_POS[version];
    for (var ai = 0; ai < pos.length; ai++) {
      for (var aj = 0; aj < pos.length; aj++) {
        var ar = pos[ai];
        var ac = pos[aj];
        if (isFunc[ar][ac]) continue;
        for (var dr = -2; dr <= 2; dr++) {
          for (var dc = -2; dc <= 2; dc++) {
            var d = Math.max(Math.abs(dr), Math.abs(dc));
            setFunc(ar + dr, ac + dc, d !== 1);
          }
        }
      }
    }

    // Reserve format areas + dark module
    for (var f = 0; f < 9; f++) {
      if (f !== 6) {
        setFunc(8, f, false);
        setFunc(f, 8, false);
      }
    }
    for (var f2 = 0; f2 < 8; f2++) {
      setFunc(8, size - 1 - f2, false);
      setFunc(size - 1 - f2, 8, false);
    }
    setFunc(size - 8, 8, true);

    // Version info for V7+
    if (version >= 7) {
      var vbits = versionInfoBits(version);
      for (var vi = 0; vi < 18; vi++) {
        var bit = ((vbits >> vi) & 1) === 1;
        var vr = Math.floor(vi / 3);
        var vc = size - 11 + (vi % 3);
        setFunc(vr, vc, bit);
        setFunc(vc, vr, bit);
      }
    }

    // Place data bits (zigzag upward/downward)
    var bitIdx = 0;
    var totalBits = codewords.length * 8;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      var upward = ((right + 1) & 2) === 0;
      for (var vert = 0; vert < size; vert++) {
        var row = upward ? size - 1 - vert : vert;
        for (var dx = 0; dx < 2; dx++) {
          var col = right - dx;
          if (isFunc[row][col]) continue;
          var darkBit = 0;
          if (bitIdx < totalBits) {
            darkBit = (codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
          }
          mod[row][col] = darkBit;
          bitIdx++;
        }
      }
    }

    // Apply mask 0 ((r + c) % 2 === 0) which is deterministic and clean
    var mask = 0;
    for (var mr = 0; mr < size; mr++) {
      for (var mc = 0; mc < size; mc++) {
        if (!isFunc[mr][mc] && ((mr + mc) & 1) === 0) {
          mod[mr][mc] ^= 1;
        }
      }
    }

    // Write format info bits
    var fbits = formatInfoBits(mask);
    for (var k = 0; k <= 5; k++) setFunc(8, k, ((fbits >> k) & 1) === 1);
    setFunc(8, 7, ((fbits >> 6) & 1) === 1);
    setFunc(8, 8, ((fbits >> 7) & 1) === 1);
    setFunc(7, 8, ((fbits >> 8) & 1) === 1);
    for (var k2 = 9; k2 < 15; k2++) setFunc(14 - k2, 8, ((fbits >> k2) & 1) === 1);

    for (var k3 = 0; k3 < 8; k3++) setFunc(size - 1 - k3, 8, ((fbits >> k3) & 1) === 1);
    for (var k4 = 8; k4 < 15; k4++) setFunc(8, size - 15 + k4, ((fbits >> k4) & 1) === 1);

    return mod;
  }

  function renderQRCodeSVG(text) {
    var bytes = utf8Bytes(String(text || ''));
    var version = chooseVersion(bytes.length);
    if (version < 0) return null;
    var codewords = encodeData(bytes, version);
    var matrix = makeMatrix(version, codewords);
    var size = matrix.length;
    var quiet = 3;
    var dim = size + quiet * 2;

    var ns = 'http://www.w3.org/2000/svg';
    var svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + dim + ' ' + dim);
    svg.setAttribute('shape-rendering', 'crispEdges');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'AnyTLS QR Code');

    var bg = document.createElementNS(ns, 'rect');
    bg.setAttribute('width', String(dim));
    bg.setAttribute('height', String(dim));
    bg.setAttribute('fill', '#ffffff');
    svg.appendChild(bg);

    var pathParts = [];
    for (var r = 0; r < size; r++) {
      for (var c = 0; c < size; c++) {
        if (matrix[r][c]) {
          pathParts.push('M' + (c + quiet) + ',' + (r + quiet) + 'h1v1h-1z');
        }
      }
    }
    var path = document.createElementNS(ns, 'path');
    path.setAttribute('d', pathParts.join(''));
    path.setAttribute('fill', '#0b0e14');
    svg.appendChild(path);
    return svg;
  }

  global.AnyTLSQR = {
    renderSVG: renderQRCodeSVG
  };
})(window);
