'use strict';
// How senders of webhooks sign, each after its own documentation.
const { sha256, hmac, utf8, hex, base64, fromBase64 } = require('./sha256');

const mac = (secret, text) => hmac(utf8(secret), utf8(text));

const standard = (prefix) => ({
	id: `${prefix}-id`,
	time: `${prefix}-timestamp`,
	newId: () => `msg_${letters(24)}`,
	sign(secret, { id, time, body }) {
		const key = secret.replace(/^whsec_/, '');
		if (!/^[A-Za-z0-9+/]+={0,2}$/.test(key) || key.length % 4 === 1) throw new Error('the secret has to be "whsec_" followed by base64');
		return { [`${prefix}-signature`]: `v1,${base64(hmac(fromBase64(key), utf8(`${id}.${time}.${body}`)))}` };
	},
});

/**
 * id, time: headers that carry the number of the delivery and the time of sending. A value you set yourself is kept.
 * dated: the time stands inside the signature header.
 * sign: makes the headers that prove who sent it.
 */
const SCHEMES = {
	/** https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md */
	standard: { title: 'Standard Webhooks', ...standard('webhook') },

	/** https://docs.svix.com/receiving/verifying-payloads/how-manual */
	svix: { title: 'Svix', ...standard('svix') },

	/** https://docs.stripe.com/webhooks#verify-manually */
	stripe: {
		title: 'Stripe',
		dated: true,
		sign: (secret, { time, body }) => ({ 'Stripe-Signature': `t=${time},v1=${hex(mac(secret, `${time}.${body}`))}` }),
	},

	/** https://docs.github.com/webhooks/using-webhooks/validating-webhook-deliveries */
	github: {
		title: 'GitHub',
		id: 'X-GitHub-Delivery',
		newId: uuid,
		sign: (secret, { body }) => ({ 'X-Hub-Signature-256': `sha256=${hex(mac(secret, body))}` }),
	},

	/** https://docs.slack.dev/authentication/verifying-requests-from-slack */
	slack: {
		title: 'Slack',
		time: 'X-Slack-Request-Timestamp',
		sign: (secret, { time, body }) => ({ 'X-Slack-Signature': `v0=${hex(mac(secret, `v0:${time}:${body}`))}` }),
	},

	/** https://shopify.dev/docs/apps/build/webhooks/subscribe/https */
	shopify: {
		title: 'Shopify',
		id: 'X-Shopify-Webhook-Id',
		newId: uuid,
		sign: (secret, { body }) => ({ 'X-Shopify-Hmac-Sha256': base64(mac(secret, body)) }),
	},

	/** https://platform.imagera.ai/docs/webhooks. Imagera sends the headers of Standard Webhooks as well, so both are set. */
	imagera: {
		title: 'Imagera',
		id: 'Imagera-Webhook-Id',
		time: 'Imagera-Webhook-Timestamp',
		newId: () => `evt_${letters(24)}`,
		sign: (secret, { id, time, body }) => ({
			'Imagera-Webhook-Signature': `v1=${hex(mac(secret, `v1\n${id}\n${time}\n${hex(sha256(utf8(body)))}`))}`,
			'webhook-id': id,
			'webhook-timestamp': String(time),
			...standard('webhook').sign(secret, { id, time, body }),
		}),
	},
};

function letters(count) {
	const all = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
	return Array.from({ length: count }, () => all[Math.floor(Math.random() * all.length)]).join('');
}

function uuid() {
	return 'xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx'.replace(/x/g, () => Math.floor(Math.random() * 16).toString(16));
}

module.exports = { SCHEMES };
