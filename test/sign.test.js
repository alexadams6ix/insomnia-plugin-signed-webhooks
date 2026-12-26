'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { test } = require('node:test');
const plugin = require('..');
const { SCHEMES } = require('../lib/schemes');
const { hex, base64, hmac, sha256 } = require('../lib/sha256');
const { RECEIVERS, SECRETS } = require('./receivers');

/** A request as Insomnia hands it to a plugin. */
function make(headers, body) {
	const list = Object.entries(headers).map(([name, value]) => ({ name, value }));
	const find = (name) => list.filter((one) => one.name.toLowerCase() === name.toLowerCase());
	return {
		list,
		getHeader: (name) => (find(name).length ? find(name).at(-1).value || '' : null),
		removeHeader: (name) => find(name).forEach((one) => list.splice(list.indexOf(one), 1)),
		setHeader(name, value) {
			assert.equal(typeof value, 'string');
			if (find(name)[0]) find(name)[0].value = value;
			else list.push({ name, value });
		},
		getBody: () => body,
		sent: () => Object.fromEntries(list.map(({ name, value }) => [name.toLowerCase(), value])),
	};
}

const run = (headers, body) => {
	const request = make(headers, body);
	plugin.requestHooks[0]({ request });
	return request.sent();
};

const BODIES = ['{"type":"order.paid","note":"Grüße, 你好 🎉"}', '{\n  "spaces": "stay"\n}\n', JSON.stringify({ long: 'x'.repeat(5000) })];
/** They sign no time. */
const TIMELESS = ['github', 'shopify'];
/** Some libraries refuse these before they look at the signature, because they expect JSON. */
const NOT_JSON = { slack: ['', 'plain text'], shopify: ['', 'plain text'], imagera: ['', 'plain text'] };

test('SHA-256 and HMAC give what Node gives', () => {
	for (let size = 0; size < 200; size++) {
		const bytes = crypto.randomBytes(size);
		const key = crypto.randomBytes((size * 7) % 150);
		assert.equal(hex(sha256(bytes)), crypto.createHash('sha256').update(bytes).digest('hex'));
		assert.equal(base64(hmac(key, bytes)), crypto.createHmac('sha256', key).update(bytes).digest('base64'));
	}
});

for (const name of Object.keys(SCHEMES)) {
	test(`${name}: the receiver takes the right one and refuses the wrong ones`, async () => {
		for (const text of [...BODIES, ...(NOT_JSON[name] || [])]) {
			const right = run({ 'X-Sign-Webhook': `${name} ${SECRETS[name]}` }, { mimeType: 'application/json', text });
			assert.ok(!('x-sign-webhook' in right));
			assert.ok(!JSON.stringify(right).includes(SECRETS[name].slice(6)), 'the secret stays here');
			assert.equal(await RECEIVERS[name](text, right), true, text);
			for (const problem of ['forged', 'changed', 'unsigned', ...(TIMELESS.includes(name) ? [] : ['old'])]) {
				const wrong = run({ 'x-sign-webhook': `${name}:${problem} ${SECRETS[name]}` }, { mimeType: 'application/json', text });
				assert.equal(await RECEIVERS[name](text, wrong), false, `${problem}: ${text}`);
			}
		}
	});
}

test('the examples in the guides of GitHub and Slack', () => {
	assert.equal(run({ 'X-Sign-Webhook': "github It's a Secret to Everybody" }, { text: 'Hello, World!' })['x-hub-signature-256'], 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17');
	const form = 'token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c';
	const params = [...new URLSearchParams(form)].map(([name, value]) => ({ name, value }));
	assert.deepEqual(run({ 'X-Sign-Webhook': 'slack 8f742231b10e8888abcd99yyyzzz85a5', 'X-Slack-Request-Timestamp': '1531420618' }, { mimeType: 'application/x-www-form-urlencoded', params }), {
		'x-slack-request-timestamp': '1531420618',
		'x-slack-signature': 'v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503',
	});
});

test('a form is signed as it is sent', () => {
	const params = [{ name: 'a b', value: "it's (100%) ~*-._!" }, { name: 'ü', value: '你好\n+&=' }, { name: 'off', value: 'x', disabled: true }, { name: 'empty' }];
	const text = new URLSearchParams([['a b', "it's (100%) ~*-._!"], ['ü', '你好\n+&='], ['empty', '']]).toString();
	const sent = run({ 'X-Sign-Webhook': 'github key' }, { mimeType: 'application/x-www-form-urlencoded', params });
	assert.equal(sent['x-hub-signature-256'], `sha256=${crypto.createHmac('sha256', 'key').update(text).digest('hex')}`);
});

test('a number or time you set yourself is kept, so the same delivery can be sent twice', () => {
	const ask = { 'X-Sign-Webhook': `standard ${SECRETS.standard}`, 'webhook-id': 'msg_1', 'webhook-timestamp': '1700000000' };
	assert.deepEqual(run(ask, { text: '{}' }), run(ask, { text: '{}' }));
	assert.equal(run(ask, { text: '{}' })['webhook-id'], 'msg_1');
	assert.notEqual(run({ 'X-Sign-Webhook': `standard ${SECRETS.standard}` }, {})['webhook-id'], run({ 'X-Sign-Webhook': `standard ${SECRETS.standard}` }, {})['webhook-id']);
	assert.match(run({ 'X-Sign-Webhook': 'github key' }, {})['x-github-delivery'], /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$/);
});

test('requests without the header stay as they are', () => {
	assert.deepEqual(run({ Accept: '*/*' }, { fileName: 'a.bin' }), { accept: '*/*' });
});

test('mistakes are explained', () => {
	const fails = (value, body, words) => assert.throws(() => run({ 'X-Sign-Webhook': value }, body), words);
	fails('paypal key', {}, /"paypal" is not known\. Write one of standard, svix, stripe, github, slack, shopify, imagera/);
	fails('', {}, /"" is not known/);
	fails('stripe', {}, /write the secret after "stripe"/);
	fails('stripe:late key', {}, /"late" is not known\. After the colon write one of old, forged, changed, unsigned/);
	for (const name of TIMELESS) fails(`${name}:old key`, {}, /signs no time, so a receiver cannot tell an old delivery from a new one/);
	fails('standard not base64!', {}, /the secret has to be "whsec_" followed by base64/);
	fails('stripe key', { fileName: '/tmp/a.bin' }, /a file or a multipart form cannot be signed/);
});

test('the menu writes what the header needs', () => {
	const [tag] = plugin.templateTags;
	assert.equal(tag.run({}, 'standard', 'whsec_YQ==', ''), 'standard whsec_YQ==');
	assert.equal(tag.run({}, 'stripe', 'key', 'old'), 'stripe:old key');
	assert.equal(tag.liveDisplayName([{ value: 'slack' }, { value: 'x' }, { value: 'forged' }]), 'Signed webhook: Slack, signed with another secret');
	assert.deepEqual(tag.args[0].options.map((one) => one.value), Object.keys(SCHEMES));
});
