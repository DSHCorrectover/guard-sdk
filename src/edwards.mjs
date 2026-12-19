// edwards.mjs — Ed25519 point arithmetic on the twisted Edwards curve
//   -x^2 + y^2 = 1 + d x^2 y^2,  p = 2^255 - 19
// Used for the small-order public-key check (8P == identity), which is a
// *property* test, not an enumeration: it rejects any public key whose point
// has order dividing 8, regardless of encoding, independent of the OpenSSL
// version the runtime was built with.
// All arithmetic in little-endian 32-byte field elements.

const P = (1n << 255n) - 19n;

const mod = (a) => {
  const r = a % P;
  return r >= 0n ? r : r + P;
};
const inv = (a) => {
  // Fermat little theorem: a^(p-2) mod p
  let r = 1n, b = mod(a), e = P - 2n;
  while (e > 0n) {
    if (e & 1n) r = mod(r * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return r;
};

// Recover x from y on the curve: x^2 = (y^2 - 1) / (d y^2 + 1)
const D = mod(-121665n * inv(121666n));
const powmod = (b, e) => {
  let r = 1n;
  b = mod(b);
  while (e > 0n) {
    if (e & 1n) r = mod(r * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return r;
};
const SQRT_M1 = powmod(2n, (P - 1n) / 4n); // sqrt(-1) mod p

function recoverX(yBig, signBit) {
  const y = mod(yBig);
  const u = mod(y * y - 1n);        // x^2 = u / v,  u = y^2 - 1, v = d*y^2 + 1
  const v = mod(D * y * y + 1n);
  const x2 = mod(u * inv(v));
  let x = powmod(x2, (P + 3n) / 8n); // candidate sqrt
  if (mod(x * x) !== x2) x = mod(x * SQRT_M1);
  if (mod(x * x) !== x2) return null; // not on curve
  if ((x & 1n) !== BigInt(signBit)) x = mod(-x);
  return x;
}

// Edwards point addition (complete formula for a=-1 curves, RFC 8032 §5.1.4)
function add(P1, P2) {
  const [x1, y1] = P1, [x2, y2] = P2;
  const x1y2 = mod(x1 * y2), x2y1 = mod(x2 * y1);
  const y1y2 = mod(y1 * y2), x1x2 = mod(x1 * x2);
  const dxy = mod(D * x1x2 % P * y1y2);
  const denX = mod(1n + dxy);   // complete formula: never 0 on Ed25519 (d is a non-square)
  const denY = mod(1n - dxy);
  if (denX === 0n || denY === 0n) return null; // defensive; unreachable on this curve
  // batch inversion: one exp instead of two
  const invProd = inv(mod(denX * denY));
  const invX = mod(invProd * denY), invY = mod(invProd * denX);
  return [mod((x1y2 + x2y1) * invX), mod((y1y2 + x1x2) * invY)]; // a=-1: Y numerator = y1y2 + x1x2
}

// decode 32-byte little-endian encoding → [x, y] or null
export function decodePoint(enc32) {
  if (!Buffer.isBuffer(enc32) || enc32.length !== 32) return null;
  const yBig = BigInt("0x" + Buffer.from(enc32).reverse().toString("hex")) & ((1n << 255n) - 1n);
  const signBit = (enc32[31] >> 7) & 1;
  if (yBig >= P) return null; // non-canonical y
  const x = recoverX(yBig, signBit);
  if (x === null) return null;
  return [x, yBig];
}

// scalar multiply by repeated addition (scalar ≤ 8 here — fine)
export function mul8(Pt) {
  let acc = Pt;
  for (let i = 0; i < 7; i++) {
    acc = add(acc, Pt);
    if (acc === null) return null;
  }
  return acc;
}

const IDENTITY = [0n, 1n];
const eqPt = (A, B) => A[0] === B[0] && A[1] === B[1];

// true if the point has order dividing 8 (small order) → must reject as a key
export function isSmallOrder(enc32) {
  const Pt = decodePoint(enc32);
  if (Pt === null) return true; // undecodable/non-canonical → treat as invalid key
  const P8 = mul8(Pt);
  return P8 === null || eqPt(P8, IDENTITY);
}

export const IDENTITY_POINT = IDENTITY;
