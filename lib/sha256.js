'use strict';
// SHA-256 and HMAC in plain JavaScript. The sandbox of Insomnia 13 has createHmac too, but it turns the key into text,
// and a key of Standard Webhooks is bytes: its signatures would be wrong without any warning.

const START = [];
const ROUND = [];
for (let number = 2; ROUND.length < 64; number++) {
	let prime = true;
	for (let i = 2; i * i <= number; i++) if (number % i === 0) prime = false;
	if (!prime) continue;
	if (START.length < 8) START.push((Math.pow(number, 1 / 2) * 0x100000000) | 0);
	ROUND.push((Math.pow(number, 1 / 3) * 0x100000000) | 0);
}

const turn = (word, by) => (word >>> by) | (word << (32 - by));

/** @param {Uint8Array} bytes @returns {Uint8Array} */
function sha256(bytes) {
	const words = new Uint32Array((((bytes.length + 8) >> 6) + 1) * 16);
	for (let i = 0; i < bytes.length; i++) words[i >> 2] |= bytes[i] << (24 - (i % 4) * 8);
	words[bytes.length >> 2] |= 0x80 << (24 - (bytes.length % 4) * 8);
	words[words.length - 2] = Math.floor(bytes.length / 0x20000000);
	words[words.length - 1] = bytes.length << 3;
	const state = Uint32Array.from(START);
	const w = new Uint32Array(64);
	for (let block = 0; block < words.length; block += 16) {
		for (let i = 0; i < 64; i++) {
			const x = w[i - 15];
			const y = w[i - 2];
			w[i] = i < 16 ? words[block + i] : w[i - 16] + (turn(x, 7) ^ turn(x, 18) ^ (x >>> 3)) + w[i - 7] + (turn(y, 17) ^ turn(y, 19) ^ (y >>> 10));
		}
		let [a, b, c, d, e, f, g, h] = state;
		for (let i = 0; i < 64; i++) {
			const one = (h + (turn(e, 6) ^ turn(e, 11) ^ turn(e, 25)) + ((e & f) ^ (~e & g)) + ROUND[i] + w[i]) | 0;
			const two = ((turn(a, 2) ^ turn(a, 13) ^ turn(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
			[h, g, f, e, d, c, b, a] = [g, f, e, (d + one) | 0, c, b, a, (one + two) | 0];
		}
		[a, b, c, d, e, f, g, h].forEach((value, i) => (state[i] += value));
	}
	return Uint8Array.from({ length: 32 }, (_, i) => state[i >> 2] >>> (24 - (i % 4) * 8));
}

const join = (first, second) => {
	const all = new Uint8Array(first.length + second.length);
	all.set(first);
	all.set(second, first.length);
	return all;
};

/** @param {Uint8Array} key @param {Uint8Array} message @returns {Uint8Array} */
function hmac(key, message) {
	const block = new Uint8Array(64);
	block.set(key.length > 64 ? sha256(key) : key);
	const inner = sha256(join(block.map((byte) => byte ^ 0x36), message));
	return sha256(join(block.map((byte) => byte ^ 0x5c), inner));
}

const utf8 = (text) => new TextEncoder().encode(text);
const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const base64 = (bytes) => btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''));
const fromBase64 = (text) => Uint8Array.from(atob(text), (letter) => letter.charCodeAt(0));

module.exports = { sha256, hmac, utf8, hex, base64, fromBase64 };
