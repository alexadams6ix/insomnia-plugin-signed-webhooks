'use strict';
// Receivers as their makers write them: official libraries where there is one, the code of the official guide where there is none.
// Each takes the raw body and the headers in small letters, and answers true or false.
const crypto = require('node:crypto');
const { Webhook: Standard } = require('standardwebhooks');
const Stripe = require('stripe');
const { Webhook: Svix } = require('svix');

const SECRETS = {
	standard: `whsec_${Buffer.from('a key of thirty-two bytes, \xff\xfe\x80', 'latin1').toString('base64')}`,
	svix: `whsec_${Buffer.from(Array.from({ length: 24 }, (_, i) => 255 - i)).toString('base64')}`,
	stripe: 'whsec_test_3kM9sVb1',
	github: "It's a Secret to Everybody",
	slack: '8f742231b10e8888abcd99yyyzzz85a5',
	shopify: 'hush ü 秘密',
	imagera: `whsec_${'0123456789abcdef'.repeat(4)}`,
};

const same = (one, other) => one.length === other.length && crypto.timingSafeEqual(Buffer.from(one), Buffer.from(other));
const stripe = new Stripe('sk_test_none');
const passes = (check) => {
	try {
		check();
		return true;
	} catch {
		return false;
	}
};

const RECEIVERS = {
	standard: (raw, headers) => passes(() => new Standard(SECRETS.standard).verify(raw, headers)),
	svix: (raw, headers) => passes(() => new Svix(SECRETS.svix).verify(raw, headers)),
	stripe: (raw, headers) => passes(() => stripe.webhooks.constructEvent(raw, headers['stripe-signature'] || '', SECRETS.stripe)),
	async github(raw, headers) {
		const { verify } = await import('@octokit/webhooks-methods');
		return Boolean(headers['x-hub-signature-256']) && verify(SECRETS.github, raw, headers['x-hub-signature-256']);
	},

	/** https://docs.slack.dev/authentication/verifying-requests-from-slack */
	slack(raw, headers) {
		const time = headers['x-slack-request-timestamp'];
		if (Math.abs(Date.now() / 1000 - Number(time)) > 60 * 5) return false;
		return same(`v0=${crypto.createHmac('sha256', SECRETS.slack).update(`v0:${time}:${raw}`).digest('hex')}`, headers['x-slack-signature'] || '');
	},

	/** https://shopify.dev/docs/apps/build/webhooks/subscribe/https */
	shopify: (raw, headers) => same(crypto.createHmac('sha256', SECRETS.shopify).update(raw, 'utf8').digest('base64'), headers['x-shopify-hmac-sha256'] || ''),

	/** https://api.imagera.ai/docs/webhooks.md, word for word */
	imagera(rawBody, headers) {
		const id = headers['imagera-webhook-id'];
		const ts = headers['imagera-webhook-timestamp'];
		const sig = headers['imagera-webhook-signature'] || '';
		if (!id || !ts || Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
		const hash = crypto.createHash('sha256').update(rawBody).digest('hex');
		const expected = crypto.createHmac('sha256', SECRETS.imagera).update(`v1\n${id}\n${ts}\n${hash}`).digest();
		return sig.split(/\s+/).filter((p) => p.startsWith('v1=')).some((p) => {
			const got = Buffer.from(p.slice(3), 'hex');
			return got.length === expected.length && crypto.timingSafeEqual(got, expected);
		});
	},
};

module.exports = { RECEIVERS, SECRETS };
